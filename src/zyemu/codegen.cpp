#include "codegen.hpp"

#include "assembler.hpp"
#include "codecache.hpp"
#include "codegen.data.hpp"
#include "cpu.models.hpp"
#include "internal.hpp"
#include "registers.hpp"
#include "thread.hpp"

#include <Zydis/Decoder.h>
#include <cassert>
#include <set>
#include <sfl/static_flat_map.hpp>
#include <sfl/static_flat_set.hpp>
#include <sfl/static_vector.hpp>
#include <zyemu/platform.hpp>

namespace zyemu::codegen
{
    BodyGeneratorHandler getBodyGenerator(const DecodedInstruction& instr);

    static inline std::span<const Reg> getLargestAvailableSimdRegs() noexcept
    {
        if (platform::supportsAVX512())
        {
            return kAvailableZmmRegs;
        }
        else if (platform::supportsAVX())
        {
            return kAvailableYmmRegs;
        }
        else if (platform::supportsSSE2())
        {
            return kAvailableXmmRegs;
        }
        assert(false);
        return {};
    }

    static inline std::span<const Reg> getLargestNonVolatileSimdRegs() noexcept
    {
        if (platform::supportsAVX512())
        {
            return kNonVolatileZmmRegs;
        }
        else if (platform::supportsAVX())
        {
            return kNonVolatileYmmRegs;
        }
        else if (platform::supportsSSE2())
        {
            return kNonVolatileXmmRegs;
        }
        assert(false);
        return {};
    }

    static inline Reg getLargestSupportedReg(ZydisMachineMode mode, Reg reg)
    {
        if (!reg.isValid())
        {
            return {};
        }

        Reg regOut = ZydisRegisterGetLargestEnclosing(mode, reg);

        if (regOut.isZmm() && !platform::supportsAVX512())
        {
            const auto regIndex = regOut.value - ZYDIS_REGISTER_ZMM0;

            if (platform::supportsAVX())
            {
                // Convert to ymm.
                return Reg{ static_cast<ZydisRegister>(ZYDIS_REGISTER_YMM0 + regIndex) };
            }
            else if (platform::supportsSSE2())
            {
                // Convert to xmm.
                return Reg{ static_cast<ZydisRegister>(ZYDIS_REGISTER_XMM0 + regIndex) };
            }
            else
            {
                assert(false);
                return {};
            }
        }

        return regOut;
    }

    static inline RegSet getRegsRead(const DecodedInstruction& instr)
    {
        RegSet regs{};
        for (std::size_t i = 0; i < instr.decoded.operand_count; ++i)
        {
            const auto& op = instr.operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER)
            {
                bool isRead = false;
                if ((op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0)
                {
                    isRead = true;
                }
                if ((op.actions & ZYDIS_OPERAND_ACTION_CONDWRITE) != 0)
                {
                    // If its a conditional write, we consider it as read. For example a conditional move would be
                    // r = cond ? a : b;
                    // So we require both sources to be synced in the virtual registers.
                    isRead = true;
                }
                if ((op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE))
                {
                    // Partial read, this means we need the remaining data to be synced.
                    if (op.size < 32)
                    {
                        isRead = true;
                    }
                }
                if (isRead)
                {
                    regs.insert(op.reg.value);
                }
            }
            else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY)
            {
                if (op.mem.base != ZYDIS_REGISTER_NONE)
                {
                    regs.insert(op.mem.base);
                }
                if (op.mem.index != ZYDIS_REGISTER_NONE)
                {
                    regs.insert(op.mem.index);
                }
            }
        }
        return regs;
    }

    // Returns the registers modified by the instruction, it will always use the largest size of the register.
    static inline RegSet getRegsModified(const DecodedInstruction& instr)
    {
        RegSet regs{};
        for (std::size_t i = 0; i < instr.decoded.operand_count; ++i)
        {
            const auto& op = instr.operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER && (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0)
            {
                regs.insert(op.reg.value);
            }
        }
        return regs;
    }

    static constexpr std::array<Reg, 2> kReservedGpRegs = { x86::r12, x86::r13 };

    static StatusCode initFreeRegs(GeneratorState& state)
    {
        state.freeGpRegs.insert(state.freeGpRegs.end(), kAvailableGpRegs64.begin(), kAvailableGpRegs64.end());

        const auto simdRegs = getLargestAvailableSimdRegs();
        state.freeSimdRegs.insert(state.freeSimdRegs.end(), simdRegs.begin(), simdRegs.end());

        state.freeMmxRegs.insert(state.freeMmxRegs.end(), kAvailableMmxRegs.begin(), kAvailableMmxRegs.end());

        return StatusCode::success;
    }

    Result<Reg> allocateGpReg(GeneratorState& state, Reg preferredReg /*= {}*/)
    {
        if (state.freeGpRegs.empty())
        {
            assert(false);
            return StatusCode::noFreeRegisters;
        }

        Reg res{};

        // If we have a preferred register, try to allocate it first.
        if (preferredReg != Reg{})
        {
            auto it = std::find(state.freeGpRegs.begin(), state.freeGpRegs.end(), preferredReg);
            if (it != state.freeGpRegs.end())
            {
                res = *it;
                state.freeGpRegs.erase(it);
            }
        }

        if (!res.isValid())
        {
            // No preferred register, just take the first one.
            res = state.freeGpRegs.front();
            state.freeGpRegs.erase(state.freeGpRegs.begin());
        }

        state.usedGpRegs.insert(res);

        return { res };
    }

    Result<Reg> allocateSimdReg(GeneratorState& state, Reg preferredReg /*= {}*/)
    {
        if (state.freeSimdRegs.empty())
        {
            assert(false);
            return StatusCode::noFreeRegisters;
        }

        Reg res{};

        // If we have a preferred register, try to allocate it first.
        if (preferredReg != Reg{})
        {
            auto it = std::find(state.freeSimdRegs.begin(), state.freeSimdRegs.end(), preferredReg);
            if (it != state.freeSimdRegs.end())
            {
                res = *it;
                state.freeSimdRegs.erase(it);
            }
        }

        if (!res.isValid())
        {
            // No preferred register, just take the first one.
            res = state.freeSimdRegs.front();
            state.freeSimdRegs.erase(state.freeSimdRegs.begin());
        }

        state.usedSimdRegs.insert(res);
        return { res };
    }

    static Result<Reg> allocateMmxReg(GeneratorState& state, Reg preferredReg = {})
    {
        if (state.freeMmxRegs.empty())
        {
            assert(false);
            return StatusCode::noFreeRegisters;
        }

        Reg res{};

        // If we have a preferred register, try to allocate it first.
        if (preferredReg != Reg{})
        {
            auto it = std::find(state.freeMmxRegs.begin(), state.freeMmxRegs.end(), preferredReg);
            if (it != state.freeMmxRegs.end())
            {
                res = *it;
                state.freeMmxRegs.erase(it);
            }
        }

        if (!res.isValid())
        {
            // No preferred register, just take the first one.
            res = state.freeMmxRegs.front();
            state.freeMmxRegs.erase(state.freeMmxRegs.begin());
        }

        state.usedMmxRegs.insert(res);
        return { res };
    }

    void releaseGpReg(GeneratorState& state, Reg reg)
    {
        if (reg.isValid())
        {
            state.freeGpRegs.push_back(x86::changeRegSize(reg, 64));
        }
    }

    static RegSet getFixedGuestRegs(ZydisMachineMode mode, const DecodedInstruction& instr)
    {
        bool usesGp8Hi = false;
        for (std::size_t i = 0; i < instr.decoded.operand_count; ++i)
        {
            const auto& op = instr.operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER && Reg{ op.reg.value }.isGp8Hi())
            {
                usesGp8Hi = true;
            }
        }

        RegSet fixed;
        const auto addRoot = [&](ZydisRegister reg) {
            if (reg == ZYDIS_REGISTER_NONE || !Reg{ reg }.isGpFamily() || !isAddressableReg(reg))
            {
                return;
            }
            fixed.insert(getLargestSupportedReg(mode, reg));
        };

        for (std::size_t i = 0; i < instr.decoded.operand_count; ++i)
        {
            const auto& op = instr.operands[i];
            const bool isFixed = usesGp8Hi || op.visibility != ZYDIS_OPERAND_VISIBILITY_EXPLICIT
                || (op.type == ZYDIS_OPERAND_TYPE_REGISTER && op.encoding == ZYDIS_OPERAND_ENCODING_NONE);
            if (!isFixed)
            {
                continue;
            }

            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER)
            {
                addRoot(op.reg.value);
            }
            else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY)
            {
                addRoot(op.mem.base);
                addRoot(op.mem.index);
            }
        }

        return fixed;
    }

    static StatusCode initGenerateState(GeneratorState& state, const DecodedInstruction& instr)
    {
        state.mode = instr.decoded.machine_mode;
        state.lblPrologue = state.assembler.createLabel();
        state.lblExit = state.assembler.createLabel();
        state.lblExitFailure = state.assembler.createLabel();

        if (auto res = initFreeRegs(state); res != StatusCode::success)
        {
            return res;
        }

        const auto fixedRegs = getFixedGuestRegs(state.mode, instr);

        state.regCtx = kVirtualCtxReg;
        state.regStackFrame = kVirtualFrameReg;

        for (const auto reg : kReservedGpRegs)
        {
            state.freeGpRegs.erase(std::remove(state.freeGpRegs.begin(), state.freeGpRegs.end(), reg), state.freeGpRegs.end());
        }

        // Get the largest registers used.
        {
            for (const auto regRead : instr.regsRead)
            {
                if (!isAddressableReg(regRead))
                    continue;

                auto regIn = getLargestSupportedReg(state.mode, regRead);
                state.regsIn.insert(regIn);
            }

            for (const auto regWrite : instr.regsModified)
            {
                if (!isAddressableReg(regWrite))
                    continue;

                auto regOut = getLargestSupportedReg(state.mode, regWrite);
                state.regsOut.insert(regOut);
            }
        }

        // Remap registers from instruction to virtual.
        {
            RegSet regsUsed = state.regsIn;
            regsUsed.insert(state.regsOut.begin(), state.regsOut.end());

            for (const auto reg : regsUsed)
            {
                if (!reg.isGpFamily() || !fixedRegs.contains(reg))
                {
                    continue;
                }

                auto remappedReg = allocateGpReg(state, reg);
                if (remappedReg.hasError())
                {
                    return remappedReg.getError();
                }

                state.regRemap[reg] = *remappedReg;
            }

            for (const auto reg : regsUsed)
            {
                if (reg.isGpFamily())
                {
                    if (fixedRegs.contains(reg))
                    {
                        continue;
                    }

                    auto remappedReg = allocateGpReg(state);
                    if (remappedReg.hasError())
                    {
                        return remappedReg.getError();
                    }

                    state.regRemap[reg] = *remappedReg;
                }
                else if (reg.isSimdFamily())
                {
                    auto remappedReg = allocateSimdReg(state, reg);
                    if (remappedReg.hasError())
                    {
                        return remappedReg.getError();
                    }
                    state.regRemap[reg] = *remappedReg;
                }
                else if (reg.isMmx())
                {
                    auto remappedReg = allocateMmxReg(state, reg);
                    if (remappedReg.hasError())
                    {
                        return remappedReg.getError();
                    }
                    state.regRemap[reg] = *remappedReg;
                }
                else
                {
                    assert(false); // Unsupported register type.
                }
            }
        }

        bool usesGp8Hi = false;
        for (std::size_t i = 0; i < instr.decoded.operand_count; ++i)
        {
            const auto& op = instr.operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER && Reg{ op.reg.value }.isGp8Hi())
            {
                usesGp8Hi = true;
            }
        }

        const auto allocateMemGpReg = [&]() -> Result<Reg> {
            if (usesGp8Hi)
            {
                for (const auto reg : { x86::rbx, x86::rcx, x86::rdx, x86::rax })
                {
                    if (std::ranges::contains(state.freeGpRegs, reg))
                    {
                        return allocateGpReg(state, reg);
                    }
                }
            }
            return allocateGpReg(state);
        };

        // Allocate registers for memory operations.
        for (std::size_t i = 0; i < instr.decoded.operand_count; ++i)
        {
            const auto& op = instr.operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.type != ZYDIS_MEMOP_TYPE_AGEN)
            {
                const bool readWrite =
                    (op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0 && (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0;
                if ((readWrite && state.flagFixup.has_value()) || (usesGp8Hi && instr.operandKind[i] == OperandKind::Gp))
                {
                    if (instr.operandKind[i] == OperandKind::Gp)
                    {
                        if (auto reg = allocateMemGpReg(); reg.hasError())
                        {
                            return reg.getError();
                        }
                        else
                        {
                            state.memRegs[i] = *reg;
                        }
                    }
                    else if (instr.operandKind[i] == OperandKind::Simd)
                    {
                        if (auto reg = allocateSimdReg(state); reg.hasError())
                        {
                            return reg.getError();
                        }
                        else
                        {
                            state.memRegs[i] = *reg;
                        }
                    }
                    else if (instr.operandKind[i] == OperandKind::Mmx)
                    {
                        if (auto reg = allocateMmxReg(state); reg.hasError())
                        {
                            return reg.getError();
                        }
                        else
                        {
                            state.memRegs[i] = *reg;
                        }
                    }
                    else
                    {
                        assert(false); // Unsupported memory operand type.
                    }
                }
            }
        }

        // Select register for status.
        if (auto regStatus = allocateGpReg(state, x86::rax); regStatus.hasError())
        {
            return regStatus.getError();
        }
        else
        {
            state.regStatus = *regStatus;
        }

        return StatusCode::success;
    }

    Reg getRemappedReg(GeneratorState& state, Reg reg)
    {
        if (!reg.isValid())
        {
            return Reg{};
        }

        const auto inputRegSize = ZydisRegisterGetWidth(state.mode, reg);
        const auto largeReg = getLargestSupportedReg(state.mode, reg);

        assert(state.regRemap.contains(largeReg));
        const auto remappedRegRoot = state.regRemap[largeReg];

        const auto resizedReg = x86::changeRegSize(remappedRegRoot, inputRegSize, reg.isGp8Hi());

        return resizedReg;
    }

    static Reg getHostRoot(Reg reg)
    {
        switch (ZydisRegisterGetClass(reg.value))
        {
            case ZYDIS_REGCLASS_GPR8:
            case ZYDIS_REGCLASS_GPR16:
            case ZYDIS_REGCLASS_GPR32:
            case ZYDIS_REGCLASS_GPR64:
                return Reg{ ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, reg.value) };
            case ZYDIS_REGCLASS_XMM:
            case ZYDIS_REGCLASS_YMM:
            case ZYDIS_REGCLASS_ZMM:
                return Reg{ ZydisRegisterEncode(ZYDIS_REGCLASS_XMM, ZydisRegisterGetId(reg.value)) };
            default:
                break;
        }
        return reg;
    }

    template<typename TFunc> static void forEachNodeReg(x86::Assembler::Nodes& nodes, TFunc&& func)
    {
        for (auto& node : nodes)
        {
            auto* instr = std::get_if<Instruction>(&node);
            if (instr == nullptr)
            {
                continue;
            }

            for (auto& op : instr->operands)
            {
                if (auto* reg = std::get_if<Reg>(&op); reg != nullptr)
                {
                    func(*reg);
                }
                else if (auto* mem = std::get_if<Mem>(&op); mem != nullptr)
                {
                    func(mem->base);
                    func(mem->index);
                }
            }
        }
    }

    static StatusCode resolveVirtualRegs(GeneratorState& state)
    {
        auto& nodes = state.assembler.getNodes();

        bool frameReferenced = false;
        state.bodyRegs.reset();
        forEachNodeReg(nodes, [&](Reg& reg) {
            if (reg == kVirtualFrameReg)
            {
                frameReferenced = true;
                return;
            }
            const auto root = getHostRoot(reg);
            if (root.isValid() && root.value <= ZYDIS_REGISTER_MAX_VALUE)
            {
                state.bodyRegs.set(root.value);
            }
        });

        state.callsOut = std::ranges::any_of(nodes, [](const x86::Assembler::Node& node) {
            const auto* instr = std::get_if<Instruction>(&node);
            return instr != nullptr && instr->mnemonic == ZYDIS_MNEMONIC_CALL;
        });
        state.needsFrame = state.callsOut || frameReferenced || state.frameAreaSize > 0;

        constexpr std::array<Reg, 7> kVolatileOrder = { x86::rcx, x86::rdx, x86::r8, x86::r9, x86::r10, x86::r11, x86::rax };

        const auto pickReg = [&](Reg reserved) -> Reg {
            if (!state.callsOut)
            {
                for (const auto reg : kVolatileOrder)
                {
                    if (!state.usedGpRegs.contains(reg) && !state.bodyRegs.test(reg.value))
                    {
                        return reg;
                    }
                }
            }
            return reserved;
        };

        const auto regCtx = pickReg(kReservedGpRegs[0]);
        state.usedGpRegs.insert(regCtx);

        Reg regFrame{};
        if (state.needsFrame)
        {
            regFrame = pickReg(kReservedGpRegs[1]);
            state.usedGpRegs.insert(regFrame);
        }

        forEachNodeReg(nodes, [&](Reg& reg) {
            if (reg == kVirtualCtxReg)
            {
                reg = regCtx;
            }
            else if (reg == kVirtualFrameReg)
            {
                reg = regFrame;
            }
        });

        state.regCtx = regCtx;
        state.regStackFrame = regFrame;

        return StatusCode::success;
    }

    static StatusCode generateEntry(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;

        // ecx/rcx is the context register upon entry.
        const auto baseReg = state.regCtx;
        const auto frameReg = state.regStackFrame;

        const auto nonVolatileSimdRegs = getLargestNonVolatileSimdRegs();

        std::int32_t saveAreaSize = 0;
        for (const auto reg : state.usedGpRegs)
        {
            if (reg != state.regStackFrame && std::ranges::contains(kNonVolatileGpRegs64, reg))
            {
                saveAreaSize += ZydisRegisterGetWidth(kHostMode, reg) / 8;
            }
        }
        for (const auto reg : state.usedSimdRegs)
        {
            if (std::ranges::contains(nonVolatileSimdRegs, reg))
            {
                saveAreaSize += ZydisRegisterGetWidth(kHostMode, reg) / 8;
            }
        }

        if (state.needsFrame)
        {
            state.volatileRegArea = state.frameAreaSize;
            state.stackFrameSize = state.frameAreaSize + ((saveAreaSize + 15) & ~15);
        }
        else
        {
            state.volatileRegArea = 0;
            state.stackFrameSize = saveAreaSize;
        }

        const auto saveBase = state.needsFrame ? frameReg : Reg{ x86::rsp };

        // Home area prologue.
        ar.bind(state.lblPrologue);

        // Setup stack frame.
        if (state.needsFrame)
        {
            ar.push(frameReg);
            if (state.memoryRWArea >= 0)
            {
                // Preserve the original SP above the frame before aligning SIMD scratch space.
                ar.mov(frameReg, x86::rsp);
                ar.lea(x86::rsp, x86::qword_ptr(x86::rsp, -state.stackFrameSize - 8));
                ar.and_(x86::rsp, Imm(-64));
                ar.mov(x86::qword_ptr(x86::rsp, state.stackFrameSize), frameReg);
            }
            else
            {
                ar.lea(x86::rsp, x86::qword_ptr(x86::rsp, -state.stackFrameSize));
            }
            ar.mov(frameReg, x86::rsp);
        }
        else if (state.stackFrameSize != 0)
        {
            ar.lea(x86::rsp, x86::qword_ptr(x86::rsp, -state.stackFrameSize));
        }

        // Save non-volatile GP registers.
        std::int32_t savedOffset = state.volatileRegArea;
        for (const auto reg : state.usedGpRegs)
        {
            if (reg != state.regStackFrame && std::ranges::contains(kNonVolatileGpRegs64, reg))
            {
                const auto regBitSize = ZydisRegisterGetWidth(kHostMode, reg);
                ar.mov(x86::ptr(regBitSize, saveBase, savedOffset), reg);
                savedOffset += regBitSize / 8;
            }
        }

        // Save non-volatile SIMD registers.
        for (const auto reg : state.usedSimdRegs)
        {
            if (std::ranges::contains(nonVolatileSimdRegs, reg))
            {
                const auto regBitSize = ZydisRegisterGetWidth(kHostMode, reg);
                if (reg.isXmm())
                {
                    ar.movups(x86::ptr(regBitSize, saveBase, savedOffset), reg);
                }
                else if (reg.isYmm())
                {
                    ar.vmovups(x86::ptr(regBitSize, saveBase, savedOffset), reg);
                }
                else if (reg.isZmm())
                {
                    ar.vmovups(x86::ptr(regBitSize, saveBase, savedOffset), x86::k0, reg);
                }
                savedOffset += regBitSize / 8;
            }
        }

        // rcx is the parameter holding the context pointer.
        ar.mov(state.regCtx, x86::rcx);

        // Synchronize virtual context into remapped registers.
        for (auto regIn : state.regsIn)
        {
            if (state.regRemap.contains(regIn) && !state.bodyRegs.test(getHostRoot(state.regRemap[regIn]).value))
            {
                continue;
            }

            if (regIn.isGpFamily())
            {
                assert(state.regRemap.contains(regIn));
                const auto remappedReg = state.regRemap[regIn];

                const auto ctxRegInfo = getContextRegInfo(state.mode, regIn);
                ar.mov(x86::changeRegSize(remappedReg, ctxRegInfo.bitSize), x86::ptr(ctxRegInfo.bitSize, baseReg, ctxRegInfo.offset));
            }
            else if (regIn.isSimdFamily())
            {
                assert(state.regRemap.contains(regIn));
                const auto remappedReg = state.regRemap[regIn];
                const auto ctxRegInfo = getContextRegInfo(state.mode, regIn);
                if (remappedReg.isXmm())
                {
                    ar.movups(remappedReg, x86::ptr(ctxRegInfo.bitSize, baseReg, ctxRegInfo.offset));
                }
                else if (remappedReg.isYmm())
                {
                    ar.vmovups(remappedReg, x86::ptr(ctxRegInfo.bitSize, baseReg, ctxRegInfo.offset));
                }
                else if (remappedReg.isZmm())
                {
                    ar.vmovups(remappedReg, x86::k0, x86::ptr(ctxRegInfo.bitSize, baseReg, ctxRegInfo.offset));
                }
            }
            else if (regIn.isMmx())
            {
                assert(state.regRemap.contains(regIn));
                const auto remappedReg = state.regRemap[regIn];
                const auto ctxRegInfo = getContextRegInfo(state.mode, regIn);
                ar.movq(remappedReg, x86::ptr(ctxRegInfo.bitSize, baseReg, ctxRegInfo.offset));
            }
            else
            {
                assert(false); // Unsupported register type.
            }
        }

        return StatusCode::success;
    }

    static StatusCode generateExit(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;

        const auto baseReg = state.regCtx;
        const auto frameReg = state.regStackFrame;
        const auto ctxStatusReg = getContextStatusReg(state.mode);

        ar.bind(state.lblExit);

        // Synchronize remapped registers back into the virtual context.
        if (state.exitSyncRegs)
        {
            for (auto regOut : state.regsOut)
            {
                if (state.regRemap.contains(regOut) && !state.bodyRegs.test(getHostRoot(state.regRemap[regOut]).value))
                {
                    continue;
                }

                if (regOut.isGpFamily())
                {
                    assert(state.regRemap.contains(regOut));
                    const auto remappedReg = state.regRemap[regOut];
                    const auto ctxRegInfo = getContextRegInfo(state.mode, regOut);
                    ar.mov(x86::ptr(ctxRegInfo.bitSize, baseReg, ctxRegInfo.offset), x86::changeRegSize(remappedReg, ctxRegInfo.bitSize));
                }
                else if (regOut.isSimdFamily())
                {
                    assert(state.regRemap.contains(regOut));
                    const auto remappedReg = state.regRemap[regOut];
                    const auto ctxRegInfo = getContextRegInfo(state.mode, regOut);
                    if (remappedReg.isXmm())
                    {
                        ar.movups(x86::ptr(ctxRegInfo.bitSize, baseReg, ctxRegInfo.offset), remappedReg);
                    }
                    else if (remappedReg.isYmm())
                    {
                        ar.vmovups(x86::ptr(ctxRegInfo.bitSize, baseReg, ctxRegInfo.offset), remappedReg);
                    }
                    else if (remappedReg.isZmm())
                    {
                        ar.vmovups(x86::ptr(ctxRegInfo.bitSize, baseReg, ctxRegInfo.offset), x86::k0, remappedReg);
                    }
                }
                else if (regOut.isMmx())
                {
                    assert(state.regRemap.contains(regOut));
                    const auto remappedReg = state.regRemap[regOut];
                    const auto ctxRegInfo = getContextRegInfo(state.mode, regOut);
                    ar.movq(x86::ptr(ctxRegInfo.bitSize, baseReg, ctxRegInfo.offset), remappedReg);
                }
                else
                {
                    assert(false);
                }
            }
        }

        ar.bind(state.lblExitFailure);

        // Move status into eax/rax.
        if (state.regStatus != x86::rax)
        {
            ar.mov(x86::rax, state.regStatus);
        }

        const auto saveBase = state.needsFrame ? frameReg : Reg{ x86::rsp };

        // Restore non-volatile GP registers.
        std::int32_t savedOffset = state.volatileRegArea;
        for (const auto reg : state.usedGpRegs)
        {
            if (reg != state.regStackFrame && std::ranges::contains(kNonVolatileGpRegs64, reg))
            {
                const auto regBitSize = ZydisRegisterGetWidth(kHostMode, reg);
                ar.mov(reg, x86::ptr(regBitSize, saveBase, savedOffset));
                savedOffset += regBitSize / 8;
            }
        }

        // Restore non-volatile SIMD registers.
        const auto nonVolatileSimdRegs = getLargestNonVolatileSimdRegs();
        for (const auto reg : state.usedSimdRegs)
        {
            if (std::ranges::contains(nonVolatileSimdRegs, reg))
            {
                const auto regBitSize = ZydisRegisterGetWidth(kHostMode, reg);
                if (reg.isXmm())
                {
                    ar.movups(reg, x86::ptr(regBitSize, saveBase, savedOffset));
                }
                else if (reg.isYmm())
                {
                    ar.vmovups(reg, x86::ptr(regBitSize, saveBase, savedOffset));
                }
                else if (reg.isZmm())
                {
                    ar.vmovups(reg, x86::k0, x86::ptr(regBitSize, saveBase, savedOffset));
                }
                savedOffset += regBitSize / 8;
            }
        }

        if (instr.flagsModified != 0 || instr.flagsRead != 0)
        {
            // This flag must be cleared. We don't use popf if instruction does not use flags in any way.
            ar.cld();
        }

        // Restore stack frame.
        if (state.needsFrame)
        {
            if (state.memoryRWArea >= 0)
                ar.mov(x86::rsp, x86::qword_ptr(frameReg, state.stackFrameSize));
            else
                ar.lea(x86::rsp, x86::qword_ptr(frameReg, state.stackFrameSize));
            ar.pop(frameReg);
        }
        else if (state.stackFrameSize != 0)
        {
            ar.lea(x86::rsp, x86::qword_ptr(x86::rsp, +state.stackFrameSize));
        }

        ar.ret();

        return StatusCode::success;
    }

    static StatusCode generateHandlerBody(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto generator = getBodyGenerator(instr);
        if (!generator)
        {
            return StatusCode::invalidInstruction;
        }

        // Generate the body of the instruction handler.
        if (auto res = generator(state, instr); res != StatusCode::success)
        {
            assert(false);
            return res;
        }

        return StatusCode::success;
    }

    static StatusCode generateInstructionHandler(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;

        // Setup the generator state.
        if (auto res = initGenerateState(state, instr); res != StatusCode::success)
        {
            return res;
        }

        // Generate the body of the instruction handler.
        if (auto res = generateHandlerBody(state, instr); res != StatusCode::success)
        {
            return res;
        }

        if (auto res = resolveVirtualRegs(state); res != StatusCode::success)
        {
            return res;
        }

        // Emit before the body.
        ar.setInsertPos(0);

        if (auto res = generateEntry(state, instr); res != StatusCode::success)
        {
            return res;
        }

        // Emit after the body.
        ar.setInsertPos(ar.getNodeCount());

        if (auto res = generateExit(state, instr); res != StatusCode::success)
        {
            return res;
        }

        // Apply optimizations.
        if (auto res = optimize(state); res != StatusCode::success)
        {
            return res;
        }

        return StatusCode::success;
    }

    static Result<DecodedInstruction> decodeInstruction(
        detail::CPUState* cpuState, std::uint64_t ip, const detail::InstructionData& instrData)
    {
        DecodedInstruction instr{};

        const auto instrBytes = instrData.buffer();

        if (auto status = ZydisDecoderDecodeFull(
                &cpuState->decoder, instrBytes.data(), instrBytes.size(), &instr.decoded, instr.operands);
            status != ZYAN_STATUS_SUCCESS)
        {
            return StatusCode::invalidInstruction;
        }

        std::array<std::uint8_t, 15> legacyBytes{};
        const auto legacyLength = models::getLegacyBitScanBytes(
            cpuState->cpuModel, instr.decoded, { reinterpret_cast<const std::uint8_t*>(instrBytes.data()), instrBytes.size() },
            legacyBytes);
        if (legacyLength != 0)
        {
            const auto originalLength = instr.decoded.length;
            if (auto status = ZydisDecoderDecodeFull(
                    &cpuState->decoder, legacyBytes.data(), legacyLength, &instr.decoded, instr.operands);
                status != ZYAN_STATUS_SUCCESS)
            {
                return StatusCode::invalidInstruction;
            }
            instr.decoded.length = originalLength;
        }

        // Handle some Zydis inaccuracies, before extracting the information.
        switch (instr.decoded.mnemonic)
        {
            case ZYDIS_MNEMONIC_CVTPI2PS:
            {
                // First operand is partial write so we need to add read.
                if (instr.decoded.operand_count > 0)
                {
                    instr.operands[0].actions |= ZYDIS_OPERAND_ACTION_READ;
                }
                break;
            }
            case ZYDIS_MNEMONIC_MOVSD:
            {
                if (instr.decoded.operand_count > 1 && instr.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER
                    && instr.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER
                    && ZydisRegisterGetClass(instr.operands[0].reg.value) == ZYDIS_REGCLASS_XMM)
                {
                    instr.operands[0].actions |= ZYDIS_OPERAND_ACTION_READ;
                }
                break;
            }
            case ZYDIS_MNEMONIC_VMASKMOVPS:
            case ZYDIS_MNEMONIC_VMASKMOVPD:
            case ZYDIS_MNEMONIC_VPMASKMOVD:
            case ZYDIS_MNEMONIC_VPMASKMOVQ:
            {
                for (std::size_t i = 0; i < instr.decoded.operand_count; ++i)
                {
                    auto& op = instr.operands[i];
                    if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && (op.actions & ZYDIS_OPERAND_ACTION_WRITE) != 0)
                    {
                        op.actions = ZYDIS_OPERAND_ACTION_CONDWRITE;
                    }
                }
                break;
            }
        }

        // Adjust rip-rel memory operands to have absolute immediate.
        for (std::size_t i = 0; i < instr.decoded.operand_count; ++i)
        {
            auto& op = instr.operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.base == ZYDIS_REGISTER_RIP)
            {
                op.mem.base = ZYDIS_REGISTER_NONE;

                // Adjust disp.
                op.mem.disp.value += ip + instr.decoded.length;
            }
        }

        // This heuristic kind of sucks but we require to know what register must be used to substitute the memory operand.
        {
            OperandKind usedOperandKind = OperandKind::Invalid;
            for (std::size_t i = 0; i < instr.decoded.operand_count; ++i)
            {
                const auto& op = instr.operands[i];
                if (op.type == ZYDIS_OPERAND_TYPE_REGISTER)
                {
                    if (!isAddressableReg(op.reg.value))
                    {
                        instr.operandKind[i] = OperandKind::Invalid;
                        continue;
                    }

                    const auto regClass = ZydisRegisterGetClass(op.reg.value);
                    switch (regClass)
                    {
                        case ZYDIS_REGCLASS_GPR8:
                        case ZYDIS_REGCLASS_GPR16:
                        case ZYDIS_REGCLASS_GPR32:
                        case ZYDIS_REGCLASS_GPR64:
                            usedOperandKind = instr.operandKind[i] = OperandKind::Gp;
                            break;
                        case ZYDIS_REGCLASS_MMX:
                            usedOperandKind = instr.operandKind[i] = OperandKind::Mmx;
                            break;
                        case ZYDIS_REGCLASS_XMM:
                        case ZYDIS_REGCLASS_YMM:
                        case ZYDIS_REGCLASS_ZMM:
                            usedOperandKind = instr.operandKind[i] = OperandKind::Simd;
                            break;
                        case ZYDIS_REGCLASS_X87:
                            usedOperandKind = instr.operandKind[i] = OperandKind::X87;
                            break;
                    }
                }
            }

            if (usedOperandKind == OperandKind::Invalid)
            {
                usedOperandKind = OperandKind::Gp;
            }

            // Handle memory operands.
            for (std::size_t i = 0; i < instr.decoded.operand_count; ++i)
            {
                const auto& op = instr.operands[i];
                if (op.type == ZYDIS_OPERAND_TYPE_MEMORY)
                {
                    instr.operandKind[i] = usedOperandKind;
                }
            }
        }

        instr.address = ip;
        instr.regsRead = getRegsRead(instr);
        instr.regsModified = getRegsModified(instr);
        instr.regsUsed = instr.regsRead;
        instr.regsUsed.insert(instr.regsModified.begin(), instr.regsModified.end());

#ifdef _MSC_VER
        // Never null.
        __assume(instr.decoded.cpu_flags != nullptr);
#endif
        instr.flagsRead = instr.decoded.cpu_flags->tested;
        instr.flagsModified = instr.decoded.cpu_flags->modified | instr.decoded.cpu_flags->set_0
            | instr.decoded.cpu_flags->set_1 | instr.decoded.cpu_flags->undefined;

        return instr;
    }

    Result<detail::CodeCacheFunc> generate(
        detail::CPUState* cpuState, std::uint64_t ip, const detail::InstructionData& instrData)
    {
        // TODO: Avoid decoding again.
        auto decoded = decodeInstruction(cpuState, ip, instrData);

        if (decoded.hasError())
        {
            return decoded.getError();
        }

        const auto cpuModel = cpuState->cpuModel;
        if (cpuModel != CpuModel::host)
        {
            if (!models::isSupported(cpuModel, decoded->decoded))
            {
                return StatusCode::exceptionInvalidOpcode;
            }

            if (!models::isSupportedByHost(decoded->decoded))
            {
                return StatusCode::invalidInstruction;
            }
        }

        // Generate instruction handler.
        GeneratorState state{};
        state.cpuModel = cpuModel;
        if (cpuModel != CpuModel::host)
        {
            detail::FlagFixup fixup{};
            if (models::buildFlagFixup(cpuModel, decoded->decoded, decoded->operands, fixup))
            {
                state.flagFixup = fixup;
            }
        }

        if (auto res = generateInstructionHandler(state, *decoded); res != StatusCode::success)
        {
            return res;
        }

        // FIXME: Proper estimate of the size.
        auto cacheRegionRes = codecache::getCacheRegion(cpuState, 64);
        if (!cacheRegionRes)
        {
            return cacheRegionRes.getError();
        }

        auto* cacheRegion = *cacheRegionRes;
        auto baseAddress = cacheRegion->base + cacheRegion->size;
        auto cacheData = cacheRegion->data + cacheRegion->size;
        auto remainingSize = cacheRegion->capacity - cacheRegion->size;

        // Encode all instructions.
        auto encodeRes = state.assembler.finalize(kHostMode, baseAddress, cacheData, remainingSize);
        if (!encodeRes && encodeRes.getError() == StatusCode::bufferTooSmall)
        {
            cacheRegionRes = codecache::getCacheRegion(cpuState, remainingSize + 1);
            if (!cacheRegionRes)
            {
                return cacheRegionRes.getError();
            }

            cacheRegion = *cacheRegionRes;
            baseAddress = cacheRegion->base + cacheRegion->size;
            cacheData = cacheRegion->data + cacheRegion->size;
            remainingSize = cacheRegion->capacity - cacheRegion->size;

            encodeRes = state.assembler.finalize(kHostMode, baseAddress, cacheData, remainingSize);
        }

        if (!encodeRes)
        {
            return StatusCode::invalidInstruction;
        }

        // Commit to the cache region.
        cacheRegion->size += *encodeRes;

        // Map the instruction handler.
        detail::CacheEntry entry{};
        entry.address = ip;
        entry.cacheAddress = baseAddress;
        entry.size = static_cast<std::uint32_t>(*encodeRes);
        entry.mnemonic = decoded->decoded.mnemonic;
        entry.func = reinterpret_cast<detail::CodeCacheFunc>(baseAddress);
        entry.instrData = instrData;

        // Insert into the cache.
        cpuState->cacheEntries.insert(ip, entry);

        return entry.func;
    }

} // namespace zyemu::codegen
