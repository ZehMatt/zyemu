#include "codegen.hpp"

#include "assembler.hpp"
#include "codegen.data.hpp"
#include "cpu.memory.hpp"
#include "cpu.models.hpp"
#include "cpu.software.hpp"
#include "thread.hpp"

#include <algorithm>
#include <array>
#include <functional>

namespace zyemu::codegen
{
    class CallSaveRestore
    {
    private:
        GeneratorState& state;
        sfl::static_vector<Reg, 8> savedRegs;
        sfl::static_vector<Reg, 32> savedSimdRegs;
        std::int32_t simdAreaSize{};
        bool savedRax{};
        bool padded{};

        void saveSimdForCall()
        {
            auto& ar = state.assembler;

            for (const auto reg : state.usedSimdRegs)
            {
                if (reg.isXmm() && !std::ranges::contains(kVolatileXmmRegs, reg))
                    continue;

                savedSimdRegs.push_back(reg);
                simdAreaSize += ZydisRegisterGetWidth(kHostMode, reg) / 8;
            }

            if (savedSimdRegs.empty())
                return;

            ar.lea(x86::rsp, x86::qword_ptr(x86::rsp, -simdAreaSize));

            std::int32_t offset = 0;
            for (const auto reg : savedSimdRegs)
            {
                const auto bitSize = ZydisRegisterGetWidth(kHostMode, reg);
                const auto mem = x86::ptr(bitSize, x86::rsp, offset);
                if (reg.isXmm())
                    ar.movups(mem, reg);
                else if (reg.isYmm())
                    ar.vmovups(mem, reg);
                else
                    ar.vmovups(mem, x86::k0, reg);
                offset += bitSize / 8;
            }
        }

        void restoreSimd()
        {
            if (savedSimdRegs.empty())
                return;

            auto& ar = state.assembler;

            std::int32_t offset = 0;
            for (const auto reg : savedSimdRegs)
            {
                const auto bitSize = ZydisRegisterGetWidth(kHostMode, reg);
                const auto mem = x86::ptr(bitSize, x86::rsp, offset);
                if (reg.isXmm())
                    ar.movups(reg, mem);
                else if (reg.isYmm())
                    ar.vmovups(reg, mem);
                else
                    ar.vmovups(reg, x86::k0, mem);
                offset += bitSize / 8;
            }

            ar.lea(x86::rsp, x86::qword_ptr(x86::rsp, simdAreaSize));

            savedSimdRegs.clear();
            simdAreaSize = 0;
        }

    public:
        explicit CallSaveRestore(GeneratorState& state)
            : state(state)
        {
        }

        void saveIfNeeded(Reg reg)
        {
            if (!state.usedGpRegs.contains(reg))
                return;
            if (!std::ranges::contains(kVolatileGpRegs64, reg))
                return;

            state.assembler.push(reg);
            savedRegs.push_back(reg);
        }

        void saveRaxIfNeeded()
        {
            if (state.regStatus != x86::rax)
            {
                state.assembler.push(x86::rax);
                savedRax = true;
            }
        }

        void saveRegsForCall()
        {
            saveIfNeeded(x86::rcx);
            saveIfNeeded(x86::rdx);
            saveIfNeeded(x86::r8);
            saveIfNeeded(x86::r9);
            saveIfNeeded(x86::r10);
            saveIfNeeded(x86::r11);

            if ((savedRegs.size() + (savedRax ? 1 : 0)) % 2 != 0)
            {
                state.assembler.lea(x86::rsp, x86::qword_ptr(x86::rsp, -8));
                padded = true;
            }

            saveSimdForCall();
        }

        void restore()
        {
            restoreSimd();

            if (padded)
            {
                state.assembler.lea(x86::rsp, x86::qword_ptr(x86::rsp, 8));
                padded = false;
            }

            // Restore in reverse order
            for (const auto& reg : std::ranges::reverse_view(savedRegs))
            {
                state.assembler.pop(reg);
            }
            savedRegs.clear();

            if (state.regStatus != x86::rax)
            {
                state.assembler.mov(state.regStatus, x86::rax);
                state.assembler.pop(x86::rax);
            }
        }
    };

    static std::int32_t getFrameArea(GeneratorState& state, std::int32_t& area, std::int32_t size)
    {
        if (area < 0)
        {
            area = state.frameAreaSize;
            state.frameAreaSize += (size + 15) & ~15;
        }
        return area;
    }

    static std::int32_t getMemoryRWArea(GeneratorState& state)
    {
        if (state.memoryRWArea < 0)
            state.frameAreaSize = (state.frameAreaSize + 63) & ~63;
        return getFrameArea(state, state.memoryRWArea, 256);
    }

    static std::int32_t getX87SaveArea(GeneratorState& state)
    {
        return getFrameArea(state, state.x87SaveArea, 128);
    }

    static std::int32_t getX87PointerArea(GeneratorState& state)
    {
        return getX87SaveArea(state) + static_cast<std::int32_t>(sizeof(detail::X87State));
    }

    static std::int32_t getX87BufferArea(GeneratorState& state)
    {
        return getFrameArea(state, state.x87BufferArea, 112);
    }

    static std::int32_t getMxcsrArea(GeneratorState& state)
    {
        return getFrameArea(state, state.mxcsrArea, 16);
    }

    static std::int32_t getFxBufferArea(GeneratorState& state)
    {
        return getFrameArea(state, state.fxBufferArea, 512);
    }

    static Mem getAddressMem(const Mem& mem)
    {
        Mem res = mem;
        const auto addressReg = res.base.isValid() ? res.base : res.index;
        res.bitSize = ZydisRegisterGetClass(addressReg.value) == ZYDIS_REGCLASS_GPR32 ? 32 : 64;
        if (res.index.value == ZYDIS_REGISTER_NONE)
        {
            res.scale = 0;
        }
        return res;
    }

    static bool isAbsoluteMem(const Mem& mem)
    {
        return mem.base.value == ZYDIS_REGISTER_NONE && mem.index.value == ZYDIS_REGISTER_NONE;
    }

    static void emitAddressCalc(x86::Assembler& ar, Reg dst, const Mem& mem)
    {
        if (isAbsoluteMem(mem))
        {
            ar.mov(dst, Imm(static_cast<std::int64_t>(mem.disp)));
            return;
        }
        ar.lea(dst, getAddressMem(mem));
    }

    static void emitGuestAddressCalc(GeneratorState& state, Reg dst, const Mem& mem)
    {
        auto& ar = state.assembler;
        emitAddressCalc(ar, dst, mem);

        std::int32_t baseOffset{};
        switch (mem.seg.value)
        {
            case ZYDIS_REGISTER_FS:
                baseOffset = static_cast<std::int32_t>(offsetof(detail::ThreadContext, fsBase));
                break;
            case ZYDIS_REGISTER_GS:
                baseOffset = static_cast<std::int32_t>(offsetof(detail::ThreadContext, gsBase));
                break;
            default:
                return;
        }

        const std::int32_t bitSize = state.mode == ZYDIS_MACHINE_MODE_LONG_64 ? 64 : 32;
        ar.add(x86::changeRegSize(dst, bitSize), x86::ptr(bitSize, state.regCtx, baseOffset));
    }

    // Memory operation helper functions
    static StatusCode performMemoryRead(
        GeneratorState& state, const Mem& memSrc, std::int32_t bitSize, std::optional<std::int32_t> bufferOffset = {})
    {
        auto& ar = state.assembler;
        CallSaveRestore callSave(state);

        callSave.saveRaxIfNeeded();
        callSave.saveRegsForCall();

        const auto regFrame = state.regStackFrame;

        // Setup call parameters
        emitGuestAddressCalc(state, x86::rdx, memSrc);                                                    // Address
        ar.lea(x86::r8, x86::qword_ptr(regFrame, bufferOffset ? *bufferOffset : getMemoryRWArea(state))); // Buffer
        ar.mov(x86::rcx, state.regCtx);                                                                   // Context
        ar.mov(x86::r9, Imm(bitSize / 8));                                                                // Size in bytes

        // Call memory::read
        ar.lea(x86::rsp, x86::qword_ptr(x86::rsp, -32));
        ar.mov(x86::rax, Imm(&memory::read));
        ar.call(x86::rax);
        ar.lea(x86::rsp, x86::qword_ptr(x86::rsp, 32));

        callSave.restore();

        // Error handling
        ar.test(state.regStatus, state.regStatus);
        ar.jnz(state.lblExitFailure);

        return StatusCode::success;
    }

    static StatusCode performBufferWrite(
        GeneratorState& state, const Mem& memDst, std::int32_t bitSize, std::optional<std::int32_t> bufferOffset = {});

    static StatusCode performMemoryWrite(GeneratorState& state, const Mem& memDst, const Operand& src, std::int32_t bitSize)
    {
        auto& ar = state.assembler;
        const auto regFrame = state.regStackFrame;

#ifdef _DEBUG
        ar.nop();
#endif

        // Write source value to buffer first
        if (std::holds_alternative<Reg>(src))
        {
            const auto& reg = std::get<Reg>(src);

            if (reg.isGpFamily())
            {
                ar.mov(x86::ptr(bitSize, regFrame, getMemoryRWArea(state)), reg);
            }
            else if (reg.isXmm())
            {
                if (bitSize <= 32)
                {
                    ar.movd(x86::dword_ptr(regFrame, getMemoryRWArea(state)), reg);
                }
                else if (bitSize <= 64)
                {
                    ar.movq(x86::qword_ptr(regFrame, getMemoryRWArea(state)), reg);
                }
                else
                {
                    ar.movups(x86::ptr(bitSize, regFrame, getMemoryRWArea(state)), reg);
                }
            }
            else if (reg.isYmm())
            {
                ar.vmovups(x86::ptr(bitSize, regFrame, getMemoryRWArea(state)), reg);
            }
            else if (reg.isZmm())
            {
                ar.vmovups(x86::ptr(bitSize, regFrame, getMemoryRWArea(state)), x86::k0, reg);
            }
            else if (reg.isMmx())
            {
                ar.movq(x86::ptr(bitSize, regFrame, getMemoryRWArea(state)), reg);
            }
            else
            {
                assert(false);
            }
        }
        else if (std::holds_alternative<Imm>(src))
        {
            const auto& imm = std::get<Imm>(src);
            // For immediate values, we need a temporary register
            auto tempReg = allocateGpReg(state);
            if (tempReg.hasError())
                return tempReg.getError();

            ar.mov(*tempReg, imm);
            ar.mov(x86::ptr(bitSize, regFrame, getMemoryRWArea(state)), x86::changeRegSize(*tempReg, memDst.bitSize));
        }
        else if (std::holds_alternative<Mem>(src))
        {
            const auto& mem = std::get<Mem>(src);
            // Need temporary register to move from memory to memory
            auto tempReg = allocateGpReg(state);
            if (tempReg.hasError())
                return tempReg.getError();

            ar.mov(x86::changeRegSize(*tempReg, mem.bitSize), mem);
            ar.mov(x86::ptr(bitSize, regFrame, getMemoryRWArea(state)), x86::changeRegSize(*tempReg, memDst.bitSize));
        }
        else
        {
            assert(false);
        }

        return performBufferWrite(state, memDst, bitSize);
    }

    static StatusCode performBufferWrite(
        GeneratorState& state, const Mem& memDst, std::int32_t bitSize, std::optional<std::int32_t> bufferOffset)
    {
        auto& ar = state.assembler;
        const auto regFrame = state.regStackFrame;

        CallSaveRestore saver(state);
        saver.saveRaxIfNeeded();
        saver.saveRegsForCall();

        // Setup call parameters
        emitGuestAddressCalc(state, x86::rdx, memDst);                                                    // Address
        ar.lea(x86::r8, x86::qword_ptr(regFrame, bufferOffset ? *bufferOffset : getMemoryRWArea(state))); // Buffer
        ar.mov(x86::rcx, state.regCtx);                                                                   // Context
        ar.mov(x86::r9, Imm(bitSize / 8));                                                                // Size in bytes

        // Call memory::write
        ar.lea(x86::rsp, x86::qword_ptr(x86::rsp, -32));
        ar.mov(x86::rax, Imm(&memory::write));
        ar.call(x86::rax);
        ar.lea(x86::rsp, x86::qword_ptr(x86::rsp, 32));

        saver.restore();

        // Error handling
        ar.test(state.regStatus, state.regStatus);
        ar.jnz(state.lblExitFailure);

        return StatusCode::success;
    }

    // Convenient wrapper for stack operations
    static bool isSegmentRegister(ZydisRegister reg)
    {
        return ZydisRegisterGetClass(reg) == ZYDIS_REGCLASS_SEGMENT;
    }

    static Mem getSegmentSelectorMem(const GeneratorState& state, ZydisRegister reg)
    {
        Mem selector{};
        selector.base = state.regCtx;
        selector.disp = getContextRegInfo(state.mode, reg).offset;
        selector.bitSize = 16;
        return selector;
    }

    static StatusCode pushToStack(GeneratorState& state, const Operand& value, std::int32_t bitSize = 64)
    {
        auto& ar = state.assembler;
        const auto baseReg = state.regCtx;
        const auto regSp = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_ESP));

        // Adjust SP.
        ar.sub(regSp, Imm(bitSize / 8));

        // Create memory operand for stack location
        Mem stackMem{};
        stackMem.base = regSp;
        stackMem.bitSize = bitSize;

        // Perform the write
        return performMemoryWrite(state, stackMem, value, bitSize);
    }

    static Result<Operand> popFromStack(GeneratorState& state, std::int32_t bitSize = 64)
    {
        auto& ar = state.assembler;
        const auto baseReg = state.regCtx;
        const auto regSp = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_ESP));

        // Create memory operand for stack location
        Mem stackMem{};
        stackMem.base = regSp;
        stackMem.bitSize = bitSize;

        // Read from stack
        auto status = performMemoryRead(state, stackMem, bitSize);
        if (status != StatusCode::success)
            return status;

        // Adjust SP
        ar.add(regSp, Imm(bitSize / 8));

        // Return memory operand pointing to the buffer
        Mem bufferMem{};
        bufferMem.base = state.regStackFrame;
        bufferMem.disp = getMemoryRWArea(state);
        bufferMem.bitSize = bitSize;

        return Operand{ bufferMem };
    }

    constexpr std::uint32_t kGuestOnlyFlags = ZYDIS_CPUFLAG_TF | ZYDIS_CPUFLAG_AC;

    static void loadReadFlags(GeneratorState& state, const DecodedInstruction& instr)
    {
        if (instr.flagsRead == 0 && instr.flagsModified == 0)
            return;

        auto& ar = state.assembler;
        const auto baseReg = state.regCtx;

        const auto ctxFlagsInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RFLAGS);
        ar.push(x86::qword_ptr(baseReg, ctxFlagsInfo.offset));
        ar.and_(x86::qword_ptr(x86::rsp), Imm(static_cast<std::int32_t>(~kGuestOnlyFlags)));
        ar.popfq();
    }

    static StatusCode storeModifiedFlags(GeneratorState& state, const DecodedInstruction& instr)
    {
        if (instr.flagsModified == 0)
            return StatusCode::success;

        auto& ar = state.assembler;
        const auto baseReg = state.regCtx;

        auto regHostFlags = allocateGpReg(state);
        if (regHostFlags.hasError())
        {
            return regHostFlags.getError();
        }

        const auto ctxFlagsInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RFLAGS);
        const auto flagsMem = x86::qword_ptr(baseReg, ctxFlagsInfo.offset);
        ar.pushfq();
        ar.pop(*regHostFlags);
        ar.and_(flagsMem, Imm(static_cast<std::int32_t>(kGuestOnlyFlags)));
        ar.or_(flagsMem, *regHostFlags);

        releaseGpReg(state, *regHostFlags);
        return StatusCode::success;
    }

    static std::int32_t getX87BufferOffset(GeneratorState& state, std::int32_t bitSize)
    {
        return bitSize > 80 ? getX87BufferArea(state) : getMemoryRWArea(state);
    }

    static StatusCode handleMemoryWrites(GeneratorState& state, const DecodedInstruction& instr)
    {
        // Process deferred memory writes from register substitution
        for (const auto& [regSrc, memDst] : state.memWrites)
        {
            auto status = regSrc.isValid()
                ? performMemoryWrite(state, memDst, Operand{ regSrc }, memDst.bitSize)
                : performBufferWrite(
                      state, memDst, memDst.bitSize,
                      isX87Instruction(instr) ? getX87BufferOffset(state, memDst.bitSize) : getMemoryRWArea(state));
            if (status != StatusCode::success)
                return status;
        }

        return StatusCode::success;
    }

    static bool isX87NonWaiting(ZydisMnemonic mnemonic)
    {
        switch (mnemonic)
        {
            case ZYDIS_MNEMONIC_FNINIT:
            case ZYDIS_MNEMONIC_FNCLEX:
            case ZYDIS_MNEMONIC_FNSTSW:
            case ZYDIS_MNEMONIC_FNSTCW:
            case ZYDIS_MNEMONIC_FNSTENV:
            case ZYDIS_MNEMONIC_FNSAVE:
                return true;
            default:
                break;
        }
        return false;
    }

    static constexpr std::int32_t kX87StateBitSize = sizeof(detail::X87State) * 8;

    static void emitX87PendingExceptionCheck(GeneratorState& state, const Label& lblFpuError)
    {
        auto& ar = state.assembler;
        const auto x87Offset = static_cast<std::int32_t>(offsetof(detail::ThreadContext, x87));
        const auto regTemp = x86::changeRegSize(state.regStatus, 16);

        ar.mov(regTemp, x86::word_ptr(state.regCtx, x87Offset + offsetof(detail::X87State, control)));
        ar.not_(regTemp);
        ar.and_(regTemp, x86::word_ptr(state.regCtx, x87Offset + offsetof(detail::X87State, status)));
        ar.test(regTemp, Imm(0x3F));
        ar.jnz(lblFpuError);
    }

    static void emitX87LoadGuestState(GeneratorState& state)
    {
        auto& ar = state.assembler;
        const auto x87Offset = static_cast<std::int32_t>(offsetof(detail::ThreadContext, x87));

        ar.fnsave(x86::ptr(kX87StateBitSize, state.regStackFrame, getX87SaveArea(state)));
        ar.frstor(x86::ptr(kX87StateBitSize, state.regCtx, x87Offset));
    }

    static void emitX87StoreGuestState(GeneratorState& state)
    {
        auto& ar = state.assembler;
        const auto x87Offset = static_cast<std::int32_t>(offsetof(detail::ThreadContext, x87));

        ar.fnsave(x86::ptr(kX87StateBitSize, state.regCtx, x87Offset));
        ar.frstor(x86::ptr(kX87StateBitSize, state.regStackFrame, getX87SaveArea(state)));
    }

    static constexpr std::int32_t kMxcsrOffset = static_cast<std::int32_t>(offsetof(detail::ThreadContext, mxcsr));
    static constexpr std::uint32_t kMxcsrFlagsMask = 0x3F;
    static constexpr std::uint32_t kMxcsrExceptionMasks = 0x1F80;

    static void emitMxcsrLoadGuest(GeneratorState& state)
    {
        auto& ar = state.assembler;
        const auto regTemp = x86::changeRegSize(state.regStatus, 32);

        ar.stmxcsr(x86::dword_ptr(state.regStackFrame, getMxcsrArea(state)));
        ar.mov(regTemp, x86::dword_ptr(state.regCtx, kMxcsrOffset));
        ar.or_(regTemp, Imm(kMxcsrExceptionMasks));
        ar.and_(regTemp, Imm(static_cast<std::int32_t>(~kMxcsrFlagsMask & software::getMxcsrMask())));
        ar.mov(x86::dword_ptr(state.regStackFrame, getMxcsrArea(state) + 4), regTemp);
        ar.ldmxcsr(x86::dword_ptr(state.regStackFrame, getMxcsrArea(state) + 4));
    }

    static void emitMxcsrStoreGuest(GeneratorState& state, Reg regTemp2, const Label& lblSimdError)
    {
        auto& ar = state.assembler;
        const auto regTemp = x86::changeRegSize(state.regStatus, 32);
        const auto regTemp2Sized = x86::changeRegSize(regTemp2, 32);

        ar.stmxcsr(x86::dword_ptr(state.regStackFrame, getMxcsrArea(state) + 4));
        ar.ldmxcsr(x86::dword_ptr(state.regStackFrame, getMxcsrArea(state)));

        ar.pushfq();
        ar.mov(regTemp, x86::dword_ptr(state.regStackFrame, getMxcsrArea(state) + 4));
        ar.and_(regTemp, Imm(kMxcsrFlagsMask));
        ar.or_(x86::dword_ptr(state.regCtx, kMxcsrOffset), regTemp);
        ar.mov(regTemp2Sized, x86::dword_ptr(state.regCtx, kMxcsrOffset));
        ar.shr(regTemp2Sized, Imm(7));
        ar.not_(regTemp2Sized);
        ar.and_(regTemp2Sized, regTemp);
        ar.test(regTemp2Sized, Imm(kMxcsrFlagsMask));
        ar.jnz(lblSimdError);
        ar.popfq();
    }

    static constexpr std::int32_t kX87InstrPointerOffset = static_cast<std::int32_t>(
        offsetof(detail::ThreadContext, x87) + offsetof(detail::X87State, instrPointer));
    static constexpr std::int32_t kX87DataPointerOffset = static_cast<std::int32_t>(
        offsetof(detail::ThreadContext, x87) + offsetof(detail::X87State, dataPointer));
    static constexpr std::int32_t kX87OpcodeOffset = static_cast<std::int32_t>(
        offsetof(detail::ThreadContext, x87) + offsetof(detail::X87State, opcode));
    static constexpr std::int32_t kX87InstrPointer64Offset = static_cast<std::int32_t>(
        offsetof(detail::ThreadContext, x87InstrPointer64));
    static constexpr std::int32_t kX87DataPointer64Offset = static_cast<std::int32_t>(
        offsetof(detail::ThreadContext, x87DataPointer64));

    static void emitX87SaveGuestPointers(GeneratorState& state)
    {
        auto& ar = state.assembler;
        const auto regTemp = x86::changeRegSize(state.regStatus, 32);

        ar.mov(regTemp, x86::dword_ptr(state.regCtx, kX87InstrPointerOffset));
        ar.mov(x86::dword_ptr(state.regStackFrame, getX87PointerArea(state)), regTemp);
        ar.mov(regTemp, x86::dword_ptr(state.regCtx, kX87DataPointerOffset));
        ar.mov(x86::dword_ptr(state.regStackFrame, getX87PointerArea(state) + 4), regTemp);
    }

    static void emitX87PatchGuestPointers(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;
        const auto regTemp64 = x86::changeRegSize(state.regStatus, 64);
        const auto regTemp32 = x86::changeRegSize(state.regStatus, 32);
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);

        const auto modrm = static_cast<std::uint32_t>(
            (instr.decoded.raw.modrm.mod << 6) | (instr.decoded.raw.modrm.reg << 3) | instr.decoded.raw.modrm.rm);
        const auto fop = ((static_cast<std::uint32_t>(instr.decoded.opcode) & 7u) << 8) | modrm;

        const auto lblSkipIp = ar.createLabel();
        ar.mov(regTemp32, x86::dword_ptr(state.regCtx, kX87InstrPointerOffset));
        ar.cmp(regTemp32, x86::dword_ptr(state.regStackFrame, getX87PointerArea(state)));
        ar.jz(lblSkipIp);
        ar.mov(regTemp64, x86::qword_ptr(state.regCtx, ctxIpInfo.offset));
        ar.mov(x86::dword_ptr(state.regCtx, kX87InstrPointerOffset), regTemp32);
        ar.mov(x86::qword_ptr(state.regCtx, kX87InstrPointer64Offset), regTemp64);
        ar.mov(x86::word_ptr(state.regCtx, kX87OpcodeOffset), Imm(fop));
        ar.bind(lblSkipIp);

        for (std::size_t i = 0; i < instr.decoded.operand_count_visible; ++i)
        {
            const auto& op = instr.operands[i];
            if (op.type != ZYDIS_OPERAND_TYPE_MEMORY)
            {
                continue;
            }

            Mem memOp{};
            memOp.bitSize = 64;
            memOp.seg = x86::Seg{ op.mem.segment };
            memOp.base = getRemappedReg(state, op.mem.base);
            memOp.index = getRemappedReg(state, op.mem.index);
            memOp.scale = memOp.index.isValid() ? op.mem.scale : 0;
            memOp.disp = op.mem.disp.value;

            const auto lblSkipDp = ar.createLabel();
            ar.mov(regTemp32, x86::dword_ptr(state.regCtx, kX87DataPointerOffset));
            ar.cmp(regTemp32, x86::dword_ptr(state.regStackFrame, getX87PointerArea(state) + 4));
            ar.jz(lblSkipDp);
            emitAddressCalc(ar, regTemp64, memOp);
            ar.mov(x86::dword_ptr(state.regCtx, kX87DataPointerOffset), regTemp32);
            ar.mov(x86::qword_ptr(state.regCtx, kX87DataPointer64Offset), regTemp64);
            ar.bind(lblSkipDp);
            break;
        }

        for (const auto [offset32, offset64] : { std::pair{ kX87InstrPointerOffset, kX87InstrPointer64Offset },
                                                 std::pair{ kX87DataPointerOffset, kX87DataPointer64Offset } })
        {
            const auto lblInSync = ar.createLabel();
            ar.mov(regTemp32, x86::dword_ptr(state.regCtx, offset32));
            ar.cmp(regTemp32, x86::dword_ptr(state.regCtx, offset64));
            ar.jz(lblInSync);
            ar.mov(x86::qword_ptr(state.regCtx, offset64), regTemp64);
            ar.bind(lblInSync);
        }
    }

    static bool usesGp8HiRegister(const DecodedInstruction& instr)
    {
        for (std::size_t i = 0; i < instr.decoded.operand_count; ++i)
        {
            const auto& op = instr.operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER && Reg{ op.reg.value }.isGp8Hi())
            {
                return true;
            }
        }
        return false;
    }

    static Reg getSubstituteReg(Reg reg, std::int32_t bitSize)
    {
        if (reg.isXmm() || reg.isYmm() || reg.isZmm())
        {
            return x86::changeRegSize(reg, std::max(bitSize, 128));
        }
        return x86::changeRegSize(reg, bitSize);
    }

    static void emitLoadFromBuffer(GeneratorState& state, Reg reg, std::int32_t bitSize)
    {
        auto& ar = state.assembler;
        const auto regFrame = state.regStackFrame;

        if (reg.isXmm())
        {
            if (bitSize <= 32)
            {
                ar.movd(reg, x86::dword_ptr(regFrame, getMemoryRWArea(state)));
            }
            else if (bitSize <= 64)
            {
                ar.movq(reg, x86::qword_ptr(regFrame, getMemoryRWArea(state)));
            }
            else
            {
                ar.movups(reg, x86::ptr(bitSize, regFrame, getMemoryRWArea(state)));
            }
        }
        else if (reg.isYmm())
        {
            ar.vmovups(reg, x86::ptr(bitSize, regFrame, getMemoryRWArea(state)));
        }
        else if (reg.isZmm())
        {
            ar.vmovups(reg, x86::k0, x86::ptr(bitSize, regFrame, getMemoryRWArea(state)));
        }
        else if (reg.isMmx())
        {
            ar.movq(reg, x86::ptr(bitSize, regFrame, getMemoryRWArea(state)));
        }
        else
        {
            ar.mov(reg, x86::ptr(bitSize, regFrame, getMemoryRWArea(state)));
        }
    }

    static Result<Operand> loadOperand(GeneratorState& state, const DecodedInstruction& instr, size_t operandIdx)
    {
        auto& ar = state.assembler;

        const auto& op = instr.operands[operandIdx];

        if (op.type == ZydisOperandType::ZYDIS_OPERAND_TYPE_REGISTER)
        {
            if (ZydisRegisterGetClass(op.reg.value) == ZYDIS_REGCLASS_X87
                || ZydisRegisterGetClass(op.reg.value) == ZYDIS_REGCLASS_MMX)
            {
                return { Reg{ op.reg.value } };
            }

            const auto srcReg = Reg{ op.reg.value };
            const auto remappedReg = getRemappedReg(state, srcReg);
            return { remappedReg };
        }
        else if (op.type == ZydisOperandType::ZYDIS_OPERAND_TYPE_MEMORY)
        {
            Mem memOpSrc{};
            memOpSrc.bitSize = op.size;
            memOpSrc.seg = x86::Seg{ op.mem.segment };
            memOpSrc.base = getRemappedReg(state, op.mem.base);
            memOpSrc.index = getRemappedReg(state, op.mem.index);
            memOpSrc.scale = op.mem.scale;
            memOpSrc.disp = op.mem.disp.value;

            if (usesX87State(instr) && op.mem.type != ZydisMemoryOperandType::ZYDIS_MEMOP_TYPE_AGEN)
            {
                if (isX87Instruction(instr) && op.size > kX87StateBitSize)
                {
                    return StatusCode::invalidInstruction;
                }

                const auto bufferOffset = isX87Instruction(instr) ? getX87BufferOffset(state, memOpSrc.bitSize)
                                                                  : getMemoryRWArea(state);

                if (op.actions & ZYDIS_OPERAND_ACTION_MASK_READ)
                {
                    if (auto status = performMemoryRead(state, memOpSrc, memOpSrc.bitSize, bufferOffset);
                        status != StatusCode::success)
                    {
                        return status;
                    }
                }

                if (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)
                {
                    state.memWrites.emplace_back(Reg{}, memOpSrc);
                }

                Mem memSrc{};
                memSrc.base = state.regStackFrame;
                memSrc.disp = bufferOffset;
                memSrc.bitSize = memOpSrc.bitSize;
                return { memSrc };
            }

            if (op.actions & ZYDIS_OPERAND_ACTION_MASK_READ)
            {
                auto status = performMemoryRead(state, memOpSrc, memOpSrc.bitSize);
                if (status != StatusCode::success)
                    return status;

                if ((op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) && !state.memRegs[operandIdx].isValid())
                {
                    state.memWrites.emplace_back(Reg{}, memOpSrc);

                    Mem memBuffer{};
                    memBuffer.base = state.regStackFrame;
                    memBuffer.disp = getMemoryRWArea(state);
                    memBuffer.bitSize = memOpSrc.bitSize;
                    return { memBuffer };
                }

                if (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)
                {
                    // Substitute memory operand with a register and defer the write.
                    const auto regSubstitute = state.memRegs[operandIdx];
                    const auto opReg = getSubstituteReg(regSubstitute, op.size);

                    // Load value from buffer into register
                    emitLoadFromBuffer(state, opReg, memOpSrc.bitSize);

                    state.memWrites.emplace_back(opReg, memOpSrc);
                    return { opReg };
                }
                else if (state.memRegs[operandIdx].isValid())
                {
                    const auto opReg = getSubstituteReg(state.memRegs[operandIdx], op.size);
                    ar.mov(opReg, x86::ptr(memOpSrc.bitSize, state.regStackFrame, getMemoryRWArea(state)));
                    return { opReg };
                }
                else
                {
                    // Return memory operand pointing to buffer
                    Mem memSrc{};
                    memSrc.base = state.regStackFrame;
                    memSrc.disp = getMemoryRWArea(state);
                    memSrc.bitSize = memOpSrc.bitSize;
                    return { memSrc };
                }
            }
            else if (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)
            {
                if (instr.operandKind[operandIdx] != OperandKind::Gp || !usesGp8HiRegister(instr))
                {
                    if (op.actions & ZYDIS_OPERAND_ACTION_CONDWRITE)
                    {
                        if (auto status = performMemoryRead(state, memOpSrc, memOpSrc.bitSize); status != StatusCode::success)
                        {
                            return status;
                        }
                    }

                    state.memWrites.emplace_back(Reg{}, memOpSrc);

                    Mem memDst{};
                    memDst.base = state.regStackFrame;
                    memDst.disp = getMemoryRWArea(state);
                    memDst.bitSize = memOpSrc.bitSize;
                    return { memDst };
                }

                // Substitute memory operand with a register and defer the write.
                const auto regSubstitute = state.memRegs[operandIdx];
                const auto opReg = getSubstituteReg(regSubstitute, op.size);

                state.memWrites.emplace_back(opReg, memOpSrc);
                return { opReg };
            }
            else
            {
                // Possible agen.
                if (op.mem.type == ZydisMemoryOperandType::ZYDIS_MEMOP_TYPE_AGEN)
                {
                    return { memOpSrc };
                }
                else
                {
                    // This should not happen.
                    assert(false);
                }
            }
        }
        else if (op.type == ZydisOperandType::ZYDIS_OPERAND_TYPE_IMMEDIATE)
        {
            if (op.imm.is_relative)
            {
                const auto val = op.imm.value.s + instr.address + instr.decoded.length;
                return { Imm{ val } };
            }

            return { Imm{ op.imm.value.s } };
        }

        assert(false); // Unsupported operand type.
        return StatusCode::invalidOperation;
    }

    struct FixupCapture
    {
        Reg value{};
        Reg valueBefore{};
        Reg source{};
        Reg flagsIn{};
        Reg count{};
    };

    static constexpr std::array<std::uint32_t, detail::kFixupFlagCount> kFixupFlagBits = { 0, 2, 4, 6, 7, 11 };
    static constexpr std::size_t kFixupOF = 5;

    static Result<Reg> allocateLegacyGpReg(GeneratorState& state)
    {
        for (const auto reg : { x86::rbx, x86::rsi, x86::rdi, x86::rbp, x86::rdx, x86::rcx, x86::rax })
        {
            if (std::ranges::contains(state.freeGpRegs, reg))
            {
                return allocateGpReg(state, reg);
            }
        }
        return StatusCode::noFreeRegisters;
    }

    static void emitZeroExtend(x86::Assembler& ar, Reg dst, const Operand& src, std::int32_t bitSize)
    {
        if (bitSize >= 64)
        {
            ar.mov(dst, src);
        }
        else if (bitSize == 32)
        {
            ar.mov(x86::changeRegSize(dst, 32), src);
        }
        else
        {
            ar.movzx(x86::changeRegSize(dst, 32), src);
        }
    }

    static void emitTestBit(x86::Assembler& ar, Reg out8, Reg reg, std::uint32_t bit, std::int32_t bitSize)
    {
        if (bitSize == 8)
        {
            ar.test(reg, Imm(static_cast<std::int32_t>(static_cast<std::int8_t>(1U << bit))));
            ar.setnz(out8);
        }
        else
        {
            ar.bt(reg, Imm(bit));
            ar.setb(out8);
        }
    }

    static void emitInsertFlagBit(x86::Assembler& ar, Reg flags, Reg bit64, std::uint32_t flagBit)
    {
        const auto bit32 = x86::changeRegSize(bit64, 32);
        ar.movzx(bit32, x86::changeRegSize(bit64, 8));
        if (flagBit != 0)
        {
            ar.shl(bit32, Imm(flagBit));
        }
        ar.and_(flags, Imm(static_cast<std::int32_t>(~(1U << flagBit))));
        ar.or_(flags, bit64);
    }

    static Operand getFixupOperand(
        GeneratorState& state, const detail::FixupOperand& op, const Instruction& newInstr, std::size_t index)
    {
        if (!op.isMemory && op.reg != ZYDIS_REGISTER_NONE)
        {
            return getRemappedReg(state, Reg{ op.reg });
        }
        return newInstr.operands[index];
    }

    static StatusCode emitFixupCapture(
        GeneratorState& state, const detail::FlagFixup& fixup, const Instruction& newInstr, FixupCapture& capture)
    {
        using detail::FlagFormula;

        auto& ar = state.assembler;

        const auto value = getFixupOperand(state, fixup.value, newInstr, 0);
        if (!std::holds_alternative<Reg>(value))
        {
            return StatusCode::invalidInstruction;
        }
        capture.value = std::get<Reg>(value);

        const bool asIfOne = std::ranges::contains(fixup.formulas, FlagFormula::asIfOne);

        if (fixup.countIsCl)
        {
            auto reg = allocateGpReg(state);
            if (reg.hasError())
            {
                return reg.getError();
            }
            capture.count = x86::changeRegSize(*reg, 32);
            ar.movzx(capture.count, getRemappedReg(state, x86::cl));
            ar.and_(capture.count, Imm(fixup.size == 64 ? 0x3F : 0x1F));
        }

        if (asIfOne)
        {
            auto reg = capture.value.isGp8Hi() ? allocateLegacyGpReg(state) : allocateGpReg(state);
            if (reg.hasError())
            {
                return reg.getError();
            }
            capture.valueBefore = *reg;
            emitZeroExtend(ar, capture.valueBefore, capture.value, fixup.size);
        }

        if (std::ranges::contains(fixup.formulas, FlagFormula::bitScanPF) || (asIfOne && fixup.mnemonic == ZYDIS_MNEMONIC_SHRD))
        {
            const auto source = getFixupOperand(state, fixup.source, newInstr, 1);
            const bool sourceIsHigh = std::holds_alternative<Reg>(source) && std::get<Reg>(source).isGp8Hi();
            auto reg = sourceIsHigh ? allocateLegacyGpReg(state) : allocateGpReg(state);
            if (reg.hasError())
            {
                return reg.getError();
            }
            capture.source = *reg;
            emitZeroExtend(ar, capture.source, source, fixup.size);
        }

        if (std::ranges::contains(fixup.formulas, FlagFormula::keep) || (asIfOne && fixup.mnemonic == ZYDIS_MNEMONIC_RCR))
        {
            auto reg = allocateGpReg(state);
            if (reg.hasError())
            {
                return reg.getError();
            }
            capture.flagsIn = *reg;
            const auto ctxFlagsInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RFLAGS);
            ar.mov(capture.flagsIn, x86::qword_ptr(state.regCtx, ctxFlagsInfo.offset));
        }

        return StatusCode::success;
    }

    static StatusCode emitDoubleShift16(
        GeneratorState& state, const DecodedInstruction& instr, const detail::FlagFixup& fixup, const Instruction& newInstr)
    {
        auto& ar = state.assembler;

        if (instr.decoded.operand_count_visible != 3 || !std::holds_alternative<Reg>(newInstr.operands[0])
            || !std::holds_alternative<Reg>(newInstr.operands[1]))
        {
            loadReadFlags(state, instr);
            ar.emit(newInstr);
            return StatusCode::success;
        }

        const bool isIntel = fixup.doubleShift16 == detail::DoubleShift16::intel;
        const auto dst = std::get<Reg>(newInstr.operands[0]);
        const auto src = std::get<Reg>(newInstr.operands[1]);

        if (!fixup.countIsCl)
        {
            const auto count = fixup.countImm & 0x1FU;
            if (count <= 16)
            {
                loadReadFlags(state, instr);
                ar.emit(newInstr);
                return StatusCode::success;
            }

            const auto reducedCount = Imm(count - 16);
            if (isIntel)
            {
                auto reg = allocateGpReg(state);
                if (reg.hasError())
                {
                    return reg.getError();
                }
                const auto temp = x86::changeRegSize(*reg, 16);
                ar.mov(temp, src);
                loadReadFlags(state, instr);
                fixup.mnemonic == ZYDIS_MNEMONIC_SHLD ? ar.shld(temp, dst, reducedCount) : ar.shrd(temp, dst, reducedCount);
                ar.mov(dst, temp);
                releaseGpReg(state, *reg);
            }
            else
            {
                loadReadFlags(state, instr);
                fixup.mnemonic == ZYDIS_MNEMONIC_SHLD ? ar.shld(dst, src, reducedCount) : ar.shrd(dst, src, reducedCount);
            }
            return StatusCode::success;
        }

        const auto regCount = getRemappedReg(state, x86::cl);
        const auto regCount64 = x86::changeRegSize(regCount, 64);

        auto regSaved = allocateGpReg(state);
        if (regSaved.hasError())
        {
            return regSaved.getError();
        }
        auto regSrc = allocateGpReg(state);
        if (regSrc.hasError())
        {
            return regSrc.getError();
        }
        auto regDst = allocateGpReg(state);
        if (regDst.hasError())
        {
            return regDst.getError();
        }

        const auto srcTemp = x86::changeRegSize(*regSrc, 16);
        const auto dstTemp = x86::changeRegSize(*regDst, 16);
        const auto lblNative = ar.createLabel();
        const auto lblDone = ar.createLabel();

        ar.test(regCount, Imm(0x10));
        ar.jz(lblNative);
        ar.test(regCount, Imm(0x0F));
        ar.jz(lblNative);

        ar.mov(*regSaved, regCount64);
        ar.mov(srcTemp, src);
        ar.mov(dstTemp, dst);
        ar.sub(regCount, Imm(16));
        loadReadFlags(state, instr);
        if (isIntel)
        {
            fixup.mnemonic == ZYDIS_MNEMONIC_SHLD ? ar.shld(srcTemp, dstTemp, regCount) : ar.shrd(srcTemp, dstTemp, regCount);
        }
        else
        {
            fixup.mnemonic == ZYDIS_MNEMONIC_SHLD ? ar.shld(dstTemp, srcTemp, regCount) : ar.shrd(dstTemp, srcTemp, regCount);
        }
        ar.mov(regCount64, *regSaved);
        ar.mov(dst, isIntel ? srcTemp : dstTemp);
        ar.jmp(lblDone);

        ar.bind(lblNative);
        loadReadFlags(state, instr);
        ar.emit(newInstr);

        ar.bind(lblDone);

        releaseGpReg(state, *regSaved);
        releaseGpReg(state, *regSrc);
        releaseGpReg(state, *regDst);

        return StatusCode::success;
    }

    static void emitAsIfOne(
        x86::Assembler& ar, const detail::FlagFixup& fixup, const FixupCapture& capture, Reg a8, Reg b8, std::uint32_t msb)
    {
        const auto before = capture.valueBefore;
        switch (fixup.mnemonic)
        {
            case ZYDIS_MNEMONIC_SHL:
            case ZYDIS_MNEMONIC_ROL:
            case ZYDIS_MNEMONIC_RCL:
            case ZYDIS_MNEMONIC_SHLD:
                emitTestBit(ar, a8, before, msb, 64);
                emitTestBit(ar, b8, before, msb - 1, 64);
                ar.xor_(a8, b8);
                break;
            case ZYDIS_MNEMONIC_SHR:
                emitTestBit(ar, a8, before, msb, 64);
                break;
            case ZYDIS_MNEMONIC_ROR:
                emitTestBit(ar, a8, before, msb, 64);
                emitTestBit(ar, b8, before, 0, 64);
                ar.xor_(a8, b8);
                break;
            case ZYDIS_MNEMONIC_RCR:
                emitTestBit(ar, a8, before, msb, 64);
                emitTestBit(ar, b8, capture.flagsIn, 0, 64);
                ar.xor_(a8, b8);
                break;
            case ZYDIS_MNEMONIC_SHRD:
                emitTestBit(ar, a8, before, msb, 64);
                emitTestBit(ar, b8, capture.source, 0, 64);
                ar.xor_(a8, b8);
                break;
            default:
                ar.xor_(a8, a8);
                break;
        }
    }

    static void emitLastStep(
        x86::Assembler& ar, const detail::FlagFixup& fixup, const FixupCapture& capture, Reg flags, Reg a8, Reg b8,
        std::uint32_t msb)
    {
        switch (fixup.mnemonic)
        {
            case ZYDIS_MNEMONIC_SHL:
            case ZYDIS_MNEMONIC_ROL:
            case ZYDIS_MNEMONIC_RCL:
            case ZYDIS_MNEMONIC_SHLD:
                emitTestBit(ar, a8, capture.value, msb, fixup.size);
                emitTestBit(ar, b8, flags, 0, 64);
                ar.xor_(a8, b8);
                break;
            case ZYDIS_MNEMONIC_ROR:
            case ZYDIS_MNEMONIC_RCR:
            case ZYDIS_MNEMONIC_SHRD:
                emitTestBit(ar, a8, capture.value, msb, fixup.size);
                emitTestBit(ar, b8, capture.value, msb - 1, fixup.size);
                ar.xor_(a8, b8);
                break;
            default:
                ar.xor_(a8, a8);
                break;
        }
    }

    static StatusCode emitFixupFlags(GeneratorState& state, const detail::FlagFixup& fixup, const FixupCapture& capture)
    {
        using detail::FlagFormula;

        auto& ar = state.assembler;

        const auto immCount = fixup.countImm & (fixup.size == 64 ? 0x3FU : 0x1FU);
        if (fixup.hasCount && !fixup.countIsCl && immCount == 0)
        {
            return StatusCode::success;
        }

        auto regFlags = allocateGpReg(state);
        if (regFlags.hasError())
        {
            return regFlags.getError();
        }
        auto regA = allocateGpReg(state);
        if (regA.hasError())
        {
            return regA.getError();
        }
        auto regB = allocateGpReg(state);
        if (regB.hasError())
        {
            return regB.getError();
        }

        const auto flags = *regFlags;
        const auto a8 = x86::changeRegSize(*regA, 8);
        const auto b8 = x86::changeRegSize(*regB, 8);
        const auto value = capture.value;
        const auto msb = static_cast<std::uint32_t>(fixup.size - 1);
        const auto ctxFlagsInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RFLAGS);
        const auto flagsMem = x86::qword_ptr(state.regCtx, ctxFlagsInfo.offset);
        const auto lblDone = ar.createLabel();

        if (fixup.countIsCl)
        {
            ar.test(capture.count, capture.count);
            ar.jz(lblDone);
        }

        ar.mov(flags, flagsMem);

        for (const auto index :
             { kFixupOF, std::size_t{ 0 }, std::size_t{ 1 }, std::size_t{ 2 }, std::size_t{ 3 }, std::size_t{ 4 } })
        {
            const auto formula = fixup.formulas[index];
            if (formula == FlagFormula::native)
            {
                continue;
            }

            Label lblSkip{};
            if (index == kFixupOF && fixup.hasCount)
            {
                if (!fixup.countIsCl)
                {
                    if (immCount < 2)
                    {
                        continue;
                    }
                }
                else
                {
                    lblSkip = ar.createLabel();
                    ar.cmp(capture.count, Imm(2));
                    ar.jb(lblSkip);
                }
            }

            const auto flagBit = kFixupFlagBits[index];
            switch (formula)
            {
                case FlagFormula::zero:
                    ar.and_(flags, Imm(static_cast<std::int32_t>(~(1U << flagBit))));
                    break;
                case FlagFormula::one:
                    ar.or_(flags, Imm(static_cast<std::int32_t>(1U << flagBit)));
                    break;
                case FlagFormula::keep:
                    emitTestBit(ar, a8, capture.flagsIn, flagBit, 64);
                    emitInsertFlagBit(ar, flags, *regA, flagBit);
                    break;
                case FlagFormula::resultZF:
                    ar.test(value, value);
                    ar.setz(a8);
                    emitInsertFlagBit(ar, flags, *regA, flagBit);
                    break;
                case FlagFormula::resultSF:
                    ar.test(value, value);
                    ar.sets(a8);
                    emitInsertFlagBit(ar, flags, *regA, flagBit);
                    break;
                case FlagFormula::resultPF:
                    ar.test(value, value);
                    ar.setp(a8);
                    emitInsertFlagBit(ar, flags, *regA, flagBit);
                    break;
                case FlagFormula::bitScanPF:
                    ar.test(capture.source, capture.source);
                    ar.setz(a8);
                    ar.test(value, value);
                    ar.setp(b8);
                    ar.or_(a8, b8);
                    emitInsertFlagBit(ar, flags, *regA, flagBit);
                    break;
                case FlagFormula::asIfOne:
                    emitAsIfOne(ar, fixup, capture, a8, b8, msb);
                    emitInsertFlagBit(ar, flags, *regA, flagBit);
                    break;
                case FlagFormula::lastStep:
                    emitLastStep(ar, fixup, capture, flags, a8, b8, msb);
                    emitInsertFlagBit(ar, flags, *regA, flagBit);
                    break;
                default:
                    break;
            }

            if (lblSkip.isValid())
            {
                ar.bind(lblSkip);
            }
        }

        if (fixup.doubleShift16 == detail::DoubleShift16::amd)
        {
            std::int32_t clearMask = 1 << kFixupFlagBits[0];
            if (fixup.mnemonic == ZYDIS_MNEMONIC_SHLD)
            {
                clearMask |= 1 << kFixupFlagBits[kFixupOF];
            }

            if (!fixup.countIsCl)
            {
                if (immCount > 16)
                {
                    ar.and_(flags, Imm(~clearMask));
                }
            }
            else
            {
                const auto lblSkipWrap = ar.createLabel();
                ar.cmp(capture.count, Imm(16));
                ar.jbe(lblSkipWrap);
                ar.and_(flags, Imm(~clearMask));
                ar.bind(lblSkipWrap);
            }
        }

        ar.mov(flagsMem, flags);
        ar.bind(lblDone);

        releaseGpReg(state, *regFlags);
        releaseGpReg(state, *regA);
        releaseGpReg(state, *regB);

        return StatusCode::success;
    }

    static void copyGuestOperandInfo(GeneratorState& state, const DecodedInstruction& instr, Instruction& newInstr)
    {
        const auto toHost = [&](ZydisRegister reg) {
            const Reg root{ ZydisRegisterGetLargestEnclosing(state.mode, reg) };
            return state.regRemap.contains(root) ? getRemappedReg(state, Reg{ reg }) : Reg{ reg };
        };

        for (std::size_t i = 0; i < instr.decoded.operand_count; ++i)
        {
            const auto& op = instr.operands[i];
            if (i >= instr.decoded.operand_count_visible)
            {
                if (op.type == ZYDIS_OPERAND_TYPE_REGISTER)
                {
                    newInstr.operands.push_back(toHost(op.reg.value));
                }
                else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY)
                {
                    newInstr.operands.push_back(
                        Mem{ op.size, Reg{ op.mem.segment }, toHost(op.mem.base), toHost(op.mem.index), 0, op.mem.scale, {} });
                }
                else
                {
                    continue;
                }
            }

            const auto index = i < instr.decoded.operand_count_visible ? i : newInstr.operands.size() - 1;
            newInstr.actions[index] = op.actions;
            newInstr.visibility[index] = op.visibility;
        }
    }

    static StatusCode generateHandlerNop(GeneratorState& state, const DecodedInstruction& instr)
    {
        // Multi-byte NOPs encode a ModRM operand but never access its value.
        // Leave the normal entry/exit and instruction hooks in place.
        const auto ip = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        state.assembler.add(x86::qword_ptr(state.regCtx, ip.offset), Imm(instr.decoded.length));
        state.assembler.mov(state.regStatus, Imm(StatusCode::success));
        return StatusCode::success;
    }

    static StatusCode generateHandlerInterrupt(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        const auto ctxFlagsInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RFLAGS);

        const auto emitTrap = [&](StatusCode status) {
            ar.add(x86::qword_ptr(state.regCtx, ctxIpInfo.offset), Imm(instr.decoded.length));
            ar.mov(state.regStatus, Imm(status));
        };

        switch (instr.decoded.mnemonic)
        {
            case ZYDIS_MNEMONIC_INT3:
                emitTrap(StatusCode::exceptionBreakpoint);
                return StatusCode::success;
            case ZYDIS_MNEMONIC_INT1:
                emitTrap(StatusCode::exceptionSingleStep);
                return StatusCode::success;
            case ZYDIS_MNEMONIC_INTO:
            {
                const auto lblNoOverflow = ar.createLabel();
                emitTrap(StatusCode::success);
                ar.test(x86::dword_ptr(state.regCtx, ctxFlagsInfo.offset), Imm(static_cast<std::int32_t>(ZYDIS_CPUFLAG_OF)));
                ar.jz(lblNoOverflow);
                ar.mov(state.regStatus, Imm(StatusCode::exceptionIntOverflow));
                ar.bind(lblNoOverflow);
                return StatusCode::success;
            }
            default:
                break;
        }

        const ZydisDecodedOperand* opVector = nullptr;
        for (std::size_t i = 0; i < instr.decoded.operand_count_visible; ++i)
        {
            if (instr.operands[i].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
            {
                opVector = &instr.operands[i];
            }
        }
        if (opVector == nullptr)
        {
            return StatusCode::invalidInstruction;
        }

        switch (static_cast<std::uint8_t>(opVector->imm.value.u))
        {
            case 0x03:
                emitTrap(StatusCode::exceptionBreakpoint);
                break;
            case 0x04:
                emitTrap(StatusCode::exceptionIntOverflow);
                break;
            case 0x29:
                emitTrap(StatusCode::fastFail);
                break;
            case 0x2C:
                emitTrap(StatusCode::assertionFailure);
                break;
            case 0x2D:
                emitTrap(StatusCode::debugService);
                break;
            case 0x2E:
                emitTrap(StatusCode::systemCall);
                break;
            default:
                ar.mov(state.regStatus, Imm(StatusCode::exceptionGeneralProtection));
                break;
        }

        return StatusCode::success;
    }

    static StatusCode generateHandlerSystemCall(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        ar.add(x86::qword_ptr(state.regCtx, ctxIpInfo.offset), Imm(instr.decoded.length));
        ar.mov(state.regStatus, Imm(StatusCode::systemCall));

        return StatusCode::success;
    }

    static StatusCode generateHandlerPrivileged(GeneratorState& state, const DecodedInstruction&)
    {
        state.assembler.mov(state.regStatus, Imm(StatusCode::exceptionGeneralProtection));

        return StatusCode::success;
    }

    static StatusCode generateHandlerGeneric(GeneratorState& state, const DecodedInstruction& instr)
    {
        for (std::size_t i = 0; i < instr.decoded.operand_count; ++i)
        {
            const auto& op = instr.operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER && ZydisRegisterGetClass(op.reg.value) == ZYDIS_REGCLASS_IP
                && (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0)
            {
                return StatusCode::invalidInstruction;
            }
        }

        auto& ar = state.assembler;

        const auto baseReg = state.regCtx;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        const auto ctxFlagsInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RFLAGS);
        const auto ctxStatusReg = getContextStatusReg(state.mode);
        const auto regStatus = state.regStatus;

        const bool isX87 = usesX87State(instr);
        const bool isX87Waiting = isX87 && !isX87NonWaiting(instr.decoded.mnemonic);
        const bool tracksX87Pointers = isX87Instruction(instr);
        const bool tracksMxcsr = usesMxcsr(instr);
        Label lblFpuError{};
        Label lblSimdError{};

        Reg regMxcsrTemp{};
        if (tracksMxcsr)
        {
            auto reg = allocateGpReg(state);
            if (reg.hasError())
            {
                return reg.getError();
            }
            regMxcsrTemp = *reg;
            lblSimdError = ar.createLabel();
        }

        const auto* fixup = state.flagFixup ? &*state.flagFixup : nullptr;
        FixupCapture capture{};

        // Handle the instruction
        {
            Instruction newInstr{};
            newInstr.mnemonic = instr.decoded.mnemonic;

            for (std::size_t i = 0; i < instr.decoded.operand_count_visible; ++i)
            {
                const auto newOp = loadOperand(state, instr, i);
                if (newOp.hasError())
                {
                    return newOp.getError();
                }
                else
                {
                    newInstr.operands.push_back(*newOp);
                }
            }

            if (newInstr.mnemonic == ZYDIS_MNEMONIC_LEA && newInstr.operands.size() == 2
                && std::holds_alternative<Mem>(newInstr.operands[1]) && isAbsoluteMem(std::get<Mem>(newInstr.operands[1])))
            {
                auto address = static_cast<std::uint64_t>(std::get<Mem>(newInstr.operands[1]).disp);
                const auto width = std::min<std::uint32_t>(instr.decoded.address_width, instr.decoded.operand_width);
                if (width < 64)
                {
                    address &= (std::uint64_t{ 1 } << width) - 1;
                }

                newInstr.mnemonic = ZYDIS_MNEMONIC_MOV;
                newInstr.operands[1] = Imm(static_cast<std::int64_t>(address));
            }

            copyGuestOperandInfo(state, instr, newInstr);

            Reg hiddenBase{};
            Reg savedHiddenBase{};
            for (std::size_t i = instr.decoded.operand_count_visible; i < instr.decoded.operand_count; ++i)
            {
                const auto& op = instr.operands[i];
                if (op.type != ZYDIS_OPERAND_TYPE_MEMORY || (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) == 0
                    || op.mem.base == ZYDIS_REGISTER_NONE || op.mem.index != ZYDIS_REGISTER_NONE
                    || ZydisRegisterGetLargestEnclosing(kHostMode, op.mem.base) == ZYDIS_REGISTER_RSP)
                {
                    continue;
                }

                Mem guestMem{};
                guestMem.bitSize = op.size;
                guestMem.seg = x86::Seg{ op.mem.segment };
                guestMem.base = getRemappedReg(state, op.mem.base);
                guestMem.disp = op.mem.disp.value;

                if (auto status = performMemoryRead(state, guestMem, guestMem.bitSize); status != StatusCode::success)
                {
                    return status;
                }
                state.memWrites.emplace_back(Reg{}, guestMem);

                auto reg = allocateGpReg(state);
                if (reg.hasError())
                {
                    return reg.getError();
                }
                savedHiddenBase = *reg;
                hiddenBase = x86::changeRegSize(guestMem.base, 64);
                break;
            }

            if (isX87Waiting)
            {
                lblFpuError = ar.createLabel();
                emitX87PendingExceptionCheck(state, lblFpuError);
            }

            if (tracksX87Pointers)
            {
                emitX87SaveGuestPointers(state);
            }

            if (isX87)
            {
                emitX87LoadGuestState(state);
            }

            if (tracksMxcsr)
            {
                emitMxcsrLoadGuest(state);
            }

            if (fixup != nullptr)
            {
                if (auto status = emitFixupCapture(state, *fixup, newInstr, capture); status != StatusCode::success)
                {
                    return status;
                }
            }

            if (fixup != nullptr && fixup->doubleShift16 != detail::DoubleShift16::none)
            {
                if (auto status = emitDoubleShift16(state, instr, *fixup, newInstr); status != StatusCode::success)
                {
                    return status;
                }
            }
            else
            {
                loadReadFlags(state, instr);

                if (hiddenBase.isValid())
                {
                    ar.mov(savedHiddenBase, hiddenBase);
                    ar.lea(hiddenBase, x86::qword_ptr(state.regStackFrame, getMemoryRWArea(state)));
                }

                ar.emit(newInstr);

                if (hiddenBase.isValid())
                {
                    ar.mov(hiddenBase, savedHiddenBase);
                    releaseGpReg(state, savedHiddenBase);
                }
            }

            if (tracksMxcsr)
            {
                emitMxcsrStoreGuest(state, regMxcsrTemp, lblSimdError);
            }

            if (isX87)
            {
                emitX87StoreGuestState(state);
            }
        }

        // Synchronize flags output.
        if (auto status = storeModifiedFlags(state, instr); status != StatusCode::success)
        {
            return status;
        }

        if (fixup != nullptr)
        {
            if (auto status = emitFixupFlags(state, *fixup, capture); status != StatusCode::success)
            {
                return status;
            }

            releaseGpReg(state, capture.count);
            releaseGpReg(state, capture.valueBefore);
            releaseGpReg(state, capture.source);
            releaseGpReg(state, capture.flagsIn);
        }

        if (tracksX87Pointers)
        {
            emitX87PatchGuestPointers(state, instr);
        }

        if (auto status = handleMemoryWrites(state, instr); status != StatusCode::success)
        {
            return status;
        }

        // Update IP.
        ar.add(x86::qword_ptr(baseReg, ctxIpInfo.offset), Imm(instr.decoded.length));

        // Status.
        ar.mov(regStatus, Imm(StatusCode::success));

        if (isX87Waiting || tracksMxcsr)
        {
            ar.jmp(state.lblExit);
        }

        if (isX87Waiting)
        {
            ar.bind(lblFpuError);
            ar.mov(regStatus, Imm(StatusCode::exceptionFloatingPointError));
            ar.jmp(state.lblExitFailure);
        }

        if (tracksMxcsr)
        {
            ar.bind(lblSimdError);
            ar.popfq();
            if (isX87)
            {
                emitX87StoreGuestState(state);
            }
            ar.mov(regStatus, Imm(StatusCode::exceptionSimdFloatingPointError));
            ar.jmp(state.lblExitFailure);
        }

        return StatusCode::success;
    }

    static StatusCode generateHandlerCall(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;

        const auto baseReg = state.regCtx;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        const auto regStatus = state.regStatus;

        const auto targetAddr = loadOperand(state, instr, 0);
        if (targetAddr.hasError())
        {
            return targetAddr.getError();
        }

        auto regTemp = allocateGpReg(state);
        if (regTemp.hasError())
        {
            return regTemp.getError();
        }

        ar.mov(x86::changeRegSize(*regTemp, instr.decoded.operand_width), *targetAddr);

        // Push return address on stack
        const auto returnAddr = Imm{ instr.address + instr.decoded.length };
        auto pushStatus = pushToStack(state, returnAddr, instr.decoded.stack_width);
        if (pushStatus != StatusCode::success)
        {
            return pushStatus;
        }

        // Update IP to target address
        ar.mov(x86::qword_ptr(baseReg, ctxIpInfo.offset), *regTemp);

        // Status.
        ar.mov(regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static StatusCode generateHandlerRet(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;

        const auto baseReg = state.regCtx;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        const auto regSp = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_ESP));
        const auto regStatus = state.regStatus;

        // Pop return address from stack
        const auto stackBits = static_cast<std::int32_t>(instr.decoded.stack_width);
        auto poppedValue = popFromStack(state, stackBits);
        if (poppedValue.hasError())
        {
            return poppedValue.getError();
        }

        // Load popped value into temp register and set IP
        auto tempReg = allocateGpReg(state);
        if (tempReg.hasError())
        {
            return tempReg.getError();
        }

        if (std::holds_alternative<Mem>(*poppedValue))
        {
            ar.mov(x86::changeRegSize(*tempReg, stackBits), std::get<Mem>(*poppedValue));
        }
        ar.mov(x86::qword_ptr(baseReg, ctxIpInfo.offset), *tempReg);

        // If immediate operand exists, adjust SP further
        if (instr.decoded.operand_count_visible > 0)
        {
            const auto& op = instr.operands[0];
            if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
            {
                ar.add(regSp, Imm(op.imm.value.u));
            }
        }

        // Set status
        ar.mov(regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static StatusCode generateHandlerPush(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;

        const auto regStatus = state.regStatus;
        const auto baseReg = state.regCtx;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);

        if (instr.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && isSegmentRegister(instr.operands[0].reg.value))
        {
            const auto regTemp = allocateGpReg(state);
            if (regTemp.hasError())
            {
                return regTemp.getError();
            }

            const auto width = instr.decoded.operand_width;
            ar.movzx(x86::changeRegSize(*regTemp, 32), getSegmentSelectorMem(state, instr.operands[0].reg.value));
            if (auto status = pushToStack(state, x86::changeRegSize(*regTemp, width), width); status != StatusCode::success)
            {
                return status;
            }
            releaseGpReg(state, *regTemp);

            ar.add(x86::qword_ptr(baseReg, ctxIpInfo.offset), Imm(instr.decoded.length));
            ar.mov(regStatus, Imm(StatusCode::success));
            return StatusCode::success;
        }

        auto src = loadOperand(state, instr, 0);
        if (src.hasError())
        {
            return src.getError();
        }

        const auto& op = instr.operands[0];
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER
            && ZydisRegisterGetLargestEnclosing(kHostMode, op.reg.value) == ZYDIS_REGISTER_RSP)
        {
            const auto regTemp = allocateGpReg(state);
            if (regTemp.hasError())
            {
                return regTemp.getError();
            }

            const auto sizedTemp = x86::changeRegSize(*regTemp, op.size);
            ar.mov(sizedTemp, *src);
            src = Operand{ sizedTemp };
        }

        auto status = pushToStack(state, *src, instr.decoded.operand_width);
        if (status != StatusCode::success)
        {
            return status;
        }

        // Update IP
        ar.add(x86::qword_ptr(baseReg, ctxIpInfo.offset), Imm(instr.decoded.length));

        // Status
        ar.mov(regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static StatusCode generateHandlerPop(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;

        const auto regStatus = state.regStatus;
        const auto baseReg = state.regCtx;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);

        // Pop value from stack
        auto poppedValue = popFromStack(state, instr.decoded.operand_width);
        if (poppedValue.hasError())
        {
            return poppedValue.getError();
        }

        // Store to destination
        const auto& op = instr.operands[0];
        if (op.type == ZydisOperandType::ZYDIS_OPERAND_TYPE_REGISTER && isSegmentRegister(op.reg.value))
        {
            const auto regTemp = allocateGpReg(state);
            if (regTemp.hasError())
            {
                return regTemp.getError();
            }

            auto selector = std::get<Mem>(*poppedValue);
            selector.bitSize = 16;

            const auto regTemp16 = x86::changeRegSize(*regTemp, 16);
            ar.mov(regTemp16, selector);
            ar.mov(getSegmentSelectorMem(state, op.reg.value), regTemp16);
            releaseGpReg(state, *regTemp);
        }
        else if (op.type == ZydisOperandType::ZYDIS_OPERAND_TYPE_REGISTER)
        {
            const auto dstReg = getRemappedReg(state, op.reg.value);
            const auto sizedReg = x86::changeRegSize(dstReg, op.size);

            if (std::holds_alternative<Mem>(*poppedValue))
            {
                ar.mov(sizedReg, std::get<Mem>(*poppedValue));
            }
        }
        else if (op.type == ZydisOperandType::ZYDIS_OPERAND_TYPE_MEMORY)
        {
            const auto regTemp = allocateGpReg(state);
            if (regTemp.hasError())
            {
                return regTemp.getError();
            }

            const auto sizedTemp = x86::changeRegSize(*regTemp, op.size);
            ar.mov(sizedTemp, *poppedValue);

            Mem memDst{};
            memDst.bitSize = op.size;
            memDst.seg = x86::Seg{ op.mem.segment };
            memDst.base = getRemappedReg(state, op.mem.base);
            memDst.index = getRemappedReg(state, op.mem.index);
            memDst.scale = op.mem.scale;
            memDst.disp = op.mem.disp.value;

            if (auto status = performMemoryWrite(state, memDst, sizedTemp, op.size); status != StatusCode::success)
            {
                return status;
            }
        }

        // Update IP
        ar.add(x86::qword_ptr(baseReg, ctxIpInfo.offset), Imm(instr.decoded.length));

        // Status
        ar.mov(regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static StatusCode generateHandlerPushFlags(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;

        const auto baseReg = state.regCtx;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        const auto ctxFlagsInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RFLAGS);
        const auto regStatus = state.regStatus;

        const auto regTemp = x86::changeRegSize(regStatus, instr.decoded.operand_width);
        ar.mov(regTemp, x86::ptr(instr.decoded.operand_width, baseReg, ctxFlagsInfo.offset));
        ar.or_(regTemp, Imm(static_cast<std::uint32_t>(ZYDIS_CPUFLAG_IF | (1u << 1))));
        if (instr.decoded.operand_width != 16)
        {
            ar.and_(regTemp, Imm(static_cast<std::int32_t>(~(ZYDIS_CPUFLAG_RF | ZYDIS_CPUFLAG_VM))));
        }

        auto status = pushToStack(state, regTemp, instr.decoded.operand_width);
        if (status != StatusCode::success)
        {
            return status;
        }

        // Update IP
        ar.add(x86::qword_ptr(baseReg, ctxIpInfo.offset), Imm(instr.decoded.length));

        // Status
        ar.mov(regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static StatusCode generateHandlerPopFlags(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;

        const auto baseReg = state.regCtx;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        const auto ctxFlagsInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RFLAGS);
        const auto regStatus = state.regStatus;

        auto poppedValue = popFromStack(state, instr.decoded.operand_width);
        if (poppedValue.hasError())
        {
            return poppedValue.getError();
        }

        constexpr std::uint32_t kModifiableFlags = ZYDIS_CPUFLAG_CF | ZYDIS_CPUFLAG_PF | ZYDIS_CPUFLAG_AF | ZYDIS_CPUFLAG_ZF
            | ZYDIS_CPUFLAG_SF | ZYDIS_CPUFLAG_TF | ZYDIS_CPUFLAG_DF | ZYDIS_CPUFLAG_OF | ZYDIS_CPUFLAG_NT | ZYDIS_CPUFLAG_AC
            | ZYDIS_CPUFLAG_ID;

        const auto operandWidth = instr.decoded.operand_width;
        const auto regTemp32 = x86::changeRegSize(regStatus, 32);

        if (operandWidth == 16)
        {
            const auto regOld = allocateGpReg(state);
            if (regOld.hasError())
            {
                return regOld.getError();
            }

            const auto regOld32 = x86::changeRegSize(*regOld, 32);

            ar.movzx(regTemp32, std::get<Mem>(*poppedValue));
            ar.and_(regTemp32, Imm(kModifiableFlags & 0xFFFFu));

            ar.mov(regOld32, x86::dword_ptr(baseReg, ctxFlagsInfo.offset));
            ar.and_(regOld32, Imm(kModifiableFlags & ~0xFFFFu));
            ar.or_(regTemp32, regOld32);
        }
        else
        {
            ar.mov(x86::changeRegSize(regStatus, operandWidth), *poppedValue);
            ar.and_(regTemp32, Imm(kModifiableFlags));
        }

        ar.or_(regTemp32, Imm(static_cast<std::uint32_t>(ZYDIS_CPUFLAG_IF | (1u << 1))));
        ar.mov(x86::qword_ptr(baseReg, ctxFlagsInfo.offset), x86::changeRegSize(regStatus, 64));

        // Update IP
        ar.add(x86::qword_ptr(baseReg, ctxIpInfo.offset), Imm(instr.decoded.length));

        // Status
        ar.mov(regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    template<ZydisMnemonic TCmovCond>
    static StatusCode generateHandlerJcc(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;

        const auto baseReg = state.regCtx;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        const auto ctxFlagsInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RFLAGS);
        const auto ctxStatusReg = getContextStatusReg(state.mode);
        const auto regStatus = state.regStatus;
        const auto regTemp = allocateGpReg(state);
        if (regTemp.hasError())
        {
            return regTemp.getError();
        }

        const auto targetAddr = loadOperand(state, instr, 0);
        if (targetAddr.hasError())
        {
            return targetAddr.getError();
        }

        // Load current flags.
        loadReadFlags(state, instr);

        // Update IP.
        ar.mov(*regTemp, x86::qword_ptr(baseReg, ctxIpInfo.offset));
        ar.lea(*regTemp, x86::qword_ptr(*regTemp, instr.decoded.length));

        // Abusing regStatus for target address.
        ar.mov(regStatus, *targetAddr);
        ar.cmovcc(TCmovCond, *regTemp, regStatus);

        ar.mov(x86::qword_ptr(baseReg, ctxIpInfo.offset), *regTemp);

        // Status.
        ar.mov(regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static StatusCode generateHandlerLoop(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;

        const auto baseReg = state.regCtx;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        const auto ctxFlagsInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RFLAGS);
        const auto mnemonic = instr.decoded.mnemonic;

        Reg guestCount{};
        for (std::size_t i = 0; i < instr.decoded.operand_count; ++i)
        {
            const auto& op = instr.operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER && Reg{ op.reg.value }.isGpFamily())
            {
                guestCount = Reg{ op.reg.value };
                break;
            }
        }
        if (!guestCount.isValid())
        {
            return StatusCode::invalidInstruction;
        }

        const auto target = loadOperand(state, instr, 0);
        if (target.hasError())
        {
            return target.getError();
        }

        const auto regNext = allocateGpReg(state);
        if (regNext.hasError())
        {
            return regNext.getError();
        }

        const auto regCount = getRemappedReg(state, guestCount);
        const auto regCount64 = x86::changeRegSize(regCount, 64);
        const auto lblDone = ar.createLabel();

        ar.mov(*regNext, x86::qword_ptr(baseReg, ctxIpInfo.offset));
        ar.lea(*regNext, x86::qword_ptr(*regNext, instr.decoded.length));

        const bool decrements = mnemonic == ZYDIS_MNEMONIC_LOOP || mnemonic == ZYDIS_MNEMONIC_LOOPE
            || mnemonic == ZYDIS_MNEMONIC_LOOPNE;
        if (decrements)
        {
            ar.lea(regCount, x86::qword_ptr(regCount64, -1));
        }

        ar.test(regCount, regCount);
        if (decrements)
        {
            ar.jz(lblDone);
        }
        else
        {
            ar.jnz(lblDone);
        }

        if (mnemonic == ZYDIS_MNEMONIC_LOOPE || mnemonic == ZYDIS_MNEMONIC_LOOPNE)
        {
            ar.test(x86::dword_ptr(baseReg, ctxFlagsInfo.offset), Imm(static_cast<std::int32_t>(ZYDIS_CPUFLAG_ZF)));
            if (mnemonic == ZYDIS_MNEMONIC_LOOPE)
            {
                ar.jz(lblDone);
            }
            else
            {
                ar.jnz(lblDone);
            }
        }

        ar.mov(*regNext, *target);
        ar.bind(lblDone);
        ar.mov(x86::qword_ptr(baseReg, ctxIpInfo.offset), *regNext);
        releaseGpReg(state, *regNext);

        ar.mov(state.regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static StatusCode generateHandlerJmp(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;

        const auto baseReg = state.regCtx;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        const auto ctxStatusReg = getContextStatusReg(state.mode);
        const auto regStatus = state.regStatus;
        const auto regTemp = allocateGpReg(state);

        if (regTemp.hasError())
        {
            return regTemp.getError();
        }

        const auto targetAddr = loadOperand(state, instr, 0);
        if (targetAddr.hasError())
        {
            return targetAddr.getError();
        }

        // Update IP.
        ar.mov(x86::changeRegSize(*regTemp, instr.decoded.operand_width), *targetAddr);
        ar.mov(x86::qword_ptr(baseReg, ctxIpInfo.offset), *regTemp);

        // Status.
        ar.mov(regStatus, Imm(StatusCode::success));
        return StatusCode::success;
    }

    static StatusCode generateHandlerDiv(GeneratorState& state, const DecodedInstruction& instr)
    {
        // Unsigned divide RDX:RAX by r/m64, with result stored in RAX := Quotient, RDX := Remainder.

        auto& ar = state.assembler;

        const auto baseReg = state.regCtx;
        const auto regStatus = state.regStatus;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);

        const auto lblDivideByZero = ar.createLabel();
        const auto lblQuotientTooLarge = ar.createLabel();

        // Check if the divisor is zero.
        auto opDivisor = loadOperand(state, instr, 0);
        if (opDivisor.hasError())
        {
            return opDivisor.getError();
        }

        ar.cmp(*opDivisor, Imm(0U));
        ar.jz(lblDivideByZero);

        // Check if the quotient is too large.
        if (instr.decoded.operand_width == 8)
        {
            const auto regDividendA = x86::ah;

            // NOTE: Sub-optimal code, this is just to avoid an impossible encoding of cmp gp8hi, rex-gp8
            ar.push(x86::rax);
            if (std::holds_alternative<Mem>(*opDivisor))
            {
                ar.shr(x86::eax, Imm(8));
                ar.cmp(x86::al, *opDivisor);
            }
            else
            {
                ar.cmp(x86::byte_ptr(x86::rsp, 1), *opDivisor);
            }
            ar.pop(x86::rax);

            ar.jae(lblQuotientTooLarge);
        }
        else
        {
            const auto regDividendA = x86::changeRegSize(x86::rdx, instr.decoded.operand_width);

            ar.cmp(regDividendA, *opDivisor);
            ar.jae(lblQuotientTooLarge);
        }

        // div.
        ar.div(*opDivisor);

        // Update IP.
        ar.add(x86::qword_ptr(baseReg, ctxIpInfo.offset), Imm(instr.decoded.length));

        // Status.
        ar.mov(regStatus, Imm(StatusCode::success));

        ar.jmp(state.lblExit);

        // Failure path.
        ar.bind(lblDivideByZero);
        ar.mov(state.regStatus, Imm(StatusCode::exceptionIntDivideError));
        ar.jmp(state.lblExitFailure);

        ar.bind(lblQuotientTooLarge);
        ar.mov(state.regStatus, Imm(StatusCode::exceptionIntOverflow));
        ar.jmp(state.lblExitFailure);

        return StatusCode::success;
    }

    static StatusCode generateHandlerIdiv(GeneratorState& state, const DecodedInstruction& instr)
    {
        // Signed divide RDX:RAX by r/m, with result stored in RAX := Quotient, RDX := Remainder.
        auto& ar = state.assembler;

        const auto baseReg = state.regCtx;
        const auto regStatus = state.regStatus;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);

        // Load divisor operand
        auto opDivisor = loadOperand(state, instr, 0);
        if (opDivisor.hasError())
        {
            return opDivisor.getError();
        }

        {
            CallSaveRestore callSave(state);

            callSave.saveRaxIfNeeded();
            callSave.saveRegsForCall();

            const auto regFrame = state.regStackFrame;

            // NOTE: Order is important, we assign the value first as rcx could be the input.
            switch (instr.decoded.operand_width)
            {
                case 8:
                    ar.mov(x86::dl, *opDivisor);
                    ar.mov(x86::rax, Imm(&software::idiv8));
                    break;
                case 16:
                    ar.mov(x86::dx, *opDivisor);
                    ar.mov(x86::rax, Imm(&software::idiv16));
                    break;
                case 32:
                    ar.mov(x86::edx, *opDivisor);
                    ar.mov(x86::rax, Imm(&software::idiv32));
                    break;
                case 64:
                    ar.mov(x86::rdx, *opDivisor);
                    ar.mov(x86::rax, Imm(&software::idiv64));
                    break;
            }

            // Setup call parameters
            ar.mov(x86::rcx, baseReg);

            ar.lea(x86::rsp, x86::qword_ptr(x86::rsp, -32));
            ar.call(x86::rax);
            ar.lea(x86::rsp, x86::qword_ptr(x86::rsp, 32));

            callSave.restore();
        }

        // Already written into context.
        state.exitSyncRegs = false;

        // Error handling
        ar.test(state.regStatus, state.regStatus);
        ar.jnz(state.lblExitFailure);

        // Update IP.
        ar.add(x86::qword_ptr(baseReg, ctxIpInfo.offset), Imm(instr.decoded.length));

        // Status.
        ar.mov(regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static Reg getStringSourceSegment(GeneratorState& state, const DecodedInstruction& instr)
    {
        const auto sourceRoot = ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_ESI);
        for (std::size_t i = 0; i < instr.decoded.operand_count; ++i)
        {
            const auto& op = instr.operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && ZydisRegisterGetLargestEnclosing(state.mode, op.mem.base) == sourceRoot)
            {
                return Reg{ op.mem.segment };
            }
        }
        return {};
    }

    static StatusCode generateHandlerLods(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;

        const auto baseReg = state.regCtx;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        const auto ctxFlagsInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RFLAGS);
        const auto regStatus = state.regStatus;

        const auto regSi = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_ESI));
        const auto regAx = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_EAX));

        const auto bitSize = instr.decoded.operand_width;
        const auto byteSize = bitSize / 8;

        const auto sizedAx = x86::changeRegSize(regAx, bitSize);

        bool hasRep = (instr.decoded.attributes & ZYDIS_ATTRIB_HAS_REP) != 0;

        // Load flags for DF
        loadReadFlags(state, instr);

        Label lblEnd, lblLoop, lblDec, lblCont;
        if (hasRep)
        {
            const auto regCx = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_ECX));

            lblEnd = ar.createLabel();
            lblLoop = ar.createLabel();

            ar.test(regCx, regCx);
            ar.jz(lblEnd);

            ar.bind(lblLoop);
        }

        // Define memory source: [RSI]
        Mem memSrc{};
        memSrc.base = regSi;
        memSrc.seg = getStringSourceSegment(state, instr);
        memSrc.bitSize = instr.decoded.address_width;

        // Perform memory read
        auto status = performMemoryRead(state, memSrc, bitSize);
        if (status != StatusCode::success)
            return status;

        // Load from buffer to sized AX
        Mem bufferMem{};
        bufferMem.base = state.regStackFrame;
        bufferMem.disp = getMemoryRWArea(state);
        bufferMem.bitSize = bitSize;

        ar.mov(sizedAx, bufferMem);

        // Adjust RSI based on DF
        lblDec = ar.createLabel();
        lblCont = ar.createLabel();

        ar.pushfq();
        ar.pop(regStatus);
        ar.bt(regStatus, 10); // DF bit.
        ar.jc(lblDec);

        ar.add(regSi, Imm(byteSize));
        ar.jmp(lblCont);

        ar.bind(lblDec);
        ar.sub(regSi, Imm(byteSize));

        ar.bind(lblCont);

        if (hasRep)
        {
            const auto regCx = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_ECX));
            ar.dec(regCx);
            ar.jnz(lblLoop);

            ar.bind(lblEnd);
        }

        // Update IP
        ar.add(x86::qword_ptr(baseReg, ctxIpInfo.offset), Imm(instr.decoded.length));

        // Status
        ar.mov(regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static StatusCode generateHandlerStos(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;

        const auto baseReg = state.regCtx;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        const auto ctxFlagsInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RFLAGS);
        const auto regStatus = state.regStatus;

        const auto regDi = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_EDI));
        const auto regAx = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_EAX));

        const auto bitSize = instr.decoded.operand_width;
        const auto byteSize = bitSize / 8;

        const auto sizedAx = x86::changeRegSize(regAx, bitSize);

        bool hasRep = (instr.decoded.attributes & ZYDIS_ATTRIB_HAS_REP) != 0;

        // Load flags for DF
        loadReadFlags(state, instr);

        Label lblEnd, lblLoop, lblDec, lblCont;
        if (hasRep)
        {
            const auto regCx = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_ECX));

            lblEnd = ar.createLabel();
            lblLoop = ar.createLabel();

            ar.test(regCx, regCx);
            ar.jz(lblEnd);

            ar.bind(lblLoop);
        }

        // Define memory destination: [RDI]
        Mem memDst{};
        memDst.base = regDi;
        memDst.bitSize = instr.decoded.address_width;

        // Perform memory write
        auto status = performMemoryWrite(state, memDst, sizedAx, instr.decoded.operand_width);
        if (status != StatusCode::success)
            return status;

        // Adjust RDI based on DF
        lblDec = ar.createLabel();
        lblCont = ar.createLabel();

        ar.pushfq();
        ar.pop(regStatus);
        ar.bt(regStatus, 10); // DF bit.
        ar.jc(lblDec);

        ar.add(regDi, Imm(byteSize));
        ar.jmp(lblCont);

        ar.bind(lblDec);
        ar.sub(regDi, Imm(byteSize));

        ar.bind(lblCont);

        if (hasRep)
        {
            const auto regCx = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_ECX));
            ar.dec(regCx);
            ar.jnz(lblLoop);

            ar.bind(lblEnd);
        }

        // STOS does not modify flags, so no storeModifiedFlags needed

        // Update IP
        ar.add(x86::qword_ptr(baseReg, ctxIpInfo.offset), Imm(instr.decoded.length));

        // Status
        ar.mov(regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static Mem getGuestMem(GeneratorState& state, const ZydisDecodedOperand& op)
    {
        Mem mem{};
        mem.bitSize = op.size;
        mem.seg = x86::Seg{ op.mem.segment };
        mem.base = getRemappedReg(state, op.mem.base);
        mem.index = getRemappedReg(state, op.mem.index);
        mem.scale = op.mem.scale;
        mem.disp = op.mem.disp.value;
        return mem;
    }

    static void emitFaultPath(GeneratorState& state, const Label& lbl, StatusCode status)
    {
        auto& ar = state.assembler;
        ar.jmp(state.lblExit);
        ar.bind(lbl);
        ar.mov(state.regStatus, Imm(status));
        ar.jmp(state.lblExitFailure);
    }

    static StatusCode generateHandlerLdmxcsr(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);

        const auto regTemp = allocateGpReg(state);
        if (regTemp.hasError())
        {
            return regTemp.getError();
        }
        const auto regTemp32 = x86::changeRegSize(*regTemp, 32);

        const auto memSrc = getGuestMem(state, instr.operands[0]);
        if (auto status = performMemoryRead(state, memSrc, 32); status != StatusCode::success)
        {
            return status;
        }

        const auto lblGp = ar.createLabel();

        ar.mov(regTemp32, x86::dword_ptr(state.regStackFrame, getMemoryRWArea(state)));
        ar.test(regTemp32, Imm(~models::getMxcsrMask(state.cpuModel)));
        ar.jnz(lblGp);
        ar.mov(x86::dword_ptr(state.regCtx, kMxcsrOffset), regTemp32);

        ar.add(x86::qword_ptr(state.regCtx, ctxIpInfo.offset), Imm(instr.decoded.length));
        ar.mov(state.regStatus, Imm(StatusCode::success));

        emitFaultPath(state, lblGp, StatusCode::exceptionGeneralProtection);

        return StatusCode::success;
    }

    static std::int32_t getSegmentBaseOffset(ZydisMnemonic mnemonic)
    {
        const bool isFs = mnemonic == ZYDIS_MNEMONIC_RDFSBASE || mnemonic == ZYDIS_MNEMONIC_WRFSBASE;
        return static_cast<std::int32_t>(
            isFs ? offsetof(detail::ThreadContext, fsBase) : offsetof(detail::ThreadContext, gsBase));
    }

    static StatusCode generateHandlerReadSegmentBase(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        const auto& op = instr.operands[0];

        ar.mov(
            getRemappedReg(state, op.reg.value), x86::ptr(op.size, state.regCtx, getSegmentBaseOffset(instr.decoded.mnemonic)));

        ar.add(x86::qword_ptr(state.regCtx, ctxIpInfo.offset), Imm(instr.decoded.length));
        ar.mov(state.regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static StatusCode generateHandlerWriteSegmentBase(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        const auto& op = instr.operands[0];
        const auto src = getRemappedReg(state, op.reg.value);

        const auto regTemp = allocateGpReg(state);
        if (regTemp.hasError())
        {
            return regTemp.getError();
        }

        const auto lblGp = ar.createLabel();

        if (op.size == 64)
        {
            ar.mov(*regTemp, src);
            ar.shl(*regTemp, Imm(16));
            ar.sar(*regTemp, Imm(16));
            ar.cmp(*regTemp, src);
            ar.jnz(lblGp);
        }
        else
        {
            ar.mov(x86::changeRegSize(*regTemp, 32), src);
        }
        ar.mov(x86::qword_ptr(state.regCtx, getSegmentBaseOffset(instr.decoded.mnemonic)), *regTemp);

        ar.add(x86::qword_ptr(state.regCtx, ctxIpInfo.offset), Imm(instr.decoded.length));
        ar.mov(state.regStatus, Imm(StatusCode::success));

        emitFaultPath(state, lblGp, StatusCode::exceptionGeneralProtection);

        return StatusCode::success;
    }

    static StatusCode generateHandlerStmxcsr(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);

        const auto regTemp = allocateGpReg(state);
        if (regTemp.hasError())
        {
            return regTemp.getError();
        }
        const auto regTemp32 = x86::changeRegSize(*regTemp, 32);

        ar.mov(regTemp32, x86::dword_ptr(state.regCtx, kMxcsrOffset));

        const auto memDst = getGuestMem(state, instr.operands[0]);
        if (auto status = performMemoryWrite(state, memDst, regTemp32, 32); status != StatusCode::success)
        {
            return status;
        }

        ar.add(x86::qword_ptr(state.regCtx, ctxIpInfo.offset), Imm(instr.decoded.length));
        ar.mov(state.regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static void emitFxCall(GeneratorState& state, const void* func, bool is64)
    {
        auto& ar = state.assembler;
        CallSaveRestore callSave(state);

        callSave.saveRaxIfNeeded();
        callSave.saveRegsForCall();

        ar.mov(x86::rcx, state.regCtx);
        ar.lea(x86::rdx, x86::qword_ptr(state.regStackFrame, getFxBufferArea(state)));
        ar.mov(x86::r8, Imm(is64 ? 1 : 0));

        ar.lea(x86::rsp, x86::qword_ptr(x86::rsp, -32));
        ar.mov(x86::rax, Imm(func));
        ar.call(x86::rax);
        ar.lea(x86::rsp, x86::qword_ptr(x86::rsp, 32));

        callSave.restore();
    }

    static StatusCode generateHandlerFxsave(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);

        const bool isRestore = instr.decoded.mnemonic == ZYDIS_MNEMONIC_FXRSTOR
            || instr.decoded.mnemonic == ZYDIS_MNEMONIC_FXRSTOR64;
        const bool is64 = instr.decoded.mnemonic == ZYDIS_MNEMONIC_FXSAVE64
            || instr.decoded.mnemonic == ZYDIS_MNEMONIC_FXRSTOR64;

        const auto regTemp = allocateGpReg(state);
        if (regTemp.hasError())
        {
            return regTemp.getError();
        }

        const auto mem = getGuestMem(state, instr.operands[0]);
        constexpr std::int32_t kAreaBitSize = static_cast<std::int32_t>(software::kFxsaveWrittenSize * 8);

        const auto lblGp = ar.createLabel();

        emitGuestAddressCalc(state, *regTemp, mem);
        ar.test(x86::changeRegSize(*regTemp, 32), Imm(15));
        ar.jnz(lblGp);

        if (isRestore)
        {
            if (auto status = performMemoryRead(state, mem, kAreaBitSize, getFxBufferArea(state));
                status != StatusCode::success)
            {
                return status;
            }

            emitFxCall(state, reinterpret_cast<const void*>(&software::fxrstor), is64);

            ar.test(state.regStatus, state.regStatus);
            ar.jnz(state.lblExitFailure);
        }
        else
        {
            emitFxCall(state, reinterpret_cast<const void*>(&software::fxsave), is64);

            if (auto status = performBufferWrite(state, mem, kAreaBitSize, getFxBufferArea(state));
                status != StatusCode::success)
            {
                return status;
            }
        }

        ar.add(x86::qword_ptr(state.regCtx, ctxIpInfo.offset), Imm(instr.decoded.length));
        ar.mov(state.regStatus, Imm(StatusCode::success));

        emitFaultPath(state, lblGp, StatusCode::exceptionGeneralProtection);

        return StatusCode::success;
    }

    static StatusCode generateHandlerBitTest(GeneratorState& state, const DecodedInstruction& instr)
    {
        const auto& opBase = instr.operands[0];
        const auto& opOffset = instr.operands[1];
        if (opBase.type != ZYDIS_OPERAND_TYPE_MEMORY || opOffset.type != ZYDIS_OPERAND_TYPE_REGISTER)
        {
            return generateHandlerGeneric(state, instr);
        }

        auto& ar = state.assembler;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);

        const auto bitSize = static_cast<std::int32_t>(opBase.size);
        const auto bitShift = bitSize == 16 ? 4 : bitSize == 32 ? 5 : 6;
        const auto byteShift = bitShift - 3;

        auto regAddr = allocateGpReg(state);
        if (regAddr.hasError())
        {
            return regAddr.getError();
        }
        auto regDisp = allocateGpReg(state);
        if (regDisp.hasError())
        {
            return regDisp.getError();
        }
        auto regValue = allocateGpReg(state);
        if (regValue.hasError())
        {
            return regValue.getError();
        }

        const auto regOffset = getRemappedReg(state, opOffset.reg.value);

        if (bitSize == 16)
        {
            ar.movsx(*regDisp, regOffset);
        }
        else if (bitSize == 32)
        {
            ar.movsxd(*regDisp, regOffset);
        }
        else
        {
            ar.mov(*regDisp, regOffset);
        }
        ar.sar(*regDisp, Imm(bitShift));
        ar.shl(*regDisp, Imm(byteShift));

        emitGuestAddressCalc(state, *regAddr, getGuestMem(state, opBase));
        ar.add(*regAddr, *regDisp);

        Mem memUnit{};
        memUnit.base = *regAddr;
        memUnit.bitSize = static_cast<std::uint16_t>(bitSize);

        if (auto status = performMemoryRead(state, memUnit, bitSize); status != StatusCode::success)
        {
            return status;
        }

        const auto regValueSized = x86::changeRegSize(*regValue, bitSize);
        ar.mov(regValueSized, x86::ptr(bitSize, state.regStackFrame, getMemoryRWArea(state)));

        loadReadFlags(state, instr);
        Instruction bitInstr{ instr.decoded.mnemonic, { regValueSized, regOffset } };
        copyGuestOperandInfo(state, instr, bitInstr);
        ar.emit(bitInstr);
        if (auto status = storeModifiedFlags(state, instr); status != StatusCode::success)
        {
            return status;
        }

        if (instr.decoded.mnemonic != ZYDIS_MNEMONIC_BT)
        {
            if (auto status = performMemoryWrite(state, memUnit, regValueSized, bitSize); status != StatusCode::success)
            {
                return status;
            }
        }

        ar.add(x86::qword_ptr(state.regCtx, ctxIpInfo.offset), Imm(instr.decoded.length));
        ar.mov(state.regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static StatusCode generateHandlerLeave(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;
        const auto sp = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_ESP));
        const auto bp = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_EBP));
        const auto width = instr.decoded.operand_width;

        // Read the guest frame before committing either register on a fault.
        Mem frame{};
        frame.base = bp;
        frame.bitSize = width;
        if (auto status = performMemoryRead(state, frame, width); status != StatusCode::success)
            return status;

        Mem value{};
        value.base = state.regStackFrame;
        value.disp = getMemoryRWArea(state);
        value.bitSize = width;
        ar.mov(sp, bp);
        ar.add(sp, Imm(width / 8));
        ar.mov(x86::changeRegSize(bp, width), value);
        const auto ip = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        ar.add(x86::qword_ptr(state.regCtx, ip.offset), Imm(instr.decoded.length));
        ar.mov(state.regStatus, Imm(StatusCode::success));
        return StatusCode::success;
    }

    static StatusCode generateHandlerEnter(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);

        const auto allocSize = static_cast<std::int64_t>(instr.operands[0].imm.value.u & 0xFFFF);
        const auto nestingLevel = static_cast<std::int32_t>(instr.operands[1].imm.value.u & 0x1F);

        const auto bitSize = static_cast<std::int32_t>(instr.decoded.operand_width);
        const auto byteSize = bitSize / 8;

        const auto regSp = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_ESP));
        const auto regBp = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_EBP));

        auto regFrame = allocateGpReg(state);
        if (regFrame.hasError())
        {
            return regFrame.getError();
        }
        auto regValue = allocateGpReg(state);
        if (regValue.hasError())
        {
            return regValue.getError();
        }

        const auto regBpSized = x86::changeRegSize(regBp, bitSize);
        const auto regFrameSized = x86::changeRegSize(*regFrame, bitSize);
        const auto regValueSized = x86::changeRegSize(*regValue, bitSize);

        if (auto status = pushToStack(state, regBpSized, bitSize); status != StatusCode::success)
        {
            return status;
        }

        const auto stackBits = static_cast<std::int32_t>(instr.decoded.stack_width);
        ar.mov(x86::changeRegSize(*regFrame, stackBits), regSp);

        if (nestingLevel > 1)
        {
            auto regPtr = allocateGpReg(state);
            if (regPtr.hasError())
            {
                return regPtr.getError();
            }
            auto regCount = allocateGpReg(state);
            if (regCount.hasError())
            {
                return regCount.getError();
            }

            const auto regCount32 = x86::changeRegSize(*regCount, 32);
            const auto regPtrSized = x86::changeRegSize(*regPtr, stackBits);
            const auto lblLoop = ar.createLabel();

            ar.mov(regPtrSized, regBp);
            ar.mov(regCount32, Imm(nestingLevel - 1));

            ar.bind(lblLoop);
            ar.sub(regPtrSized, Imm(byteSize));

            Mem memPrev{};
            memPrev.base = regPtrSized;
            memPrev.bitSize = static_cast<std::uint16_t>(bitSize);

            if (auto status = performMemoryRead(state, memPrev, bitSize); status != StatusCode::success)
            {
                return status;
            }

            ar.mov(regValueSized, x86::ptr(bitSize, state.regStackFrame, getMemoryRWArea(state)));

            if (auto status = pushToStack(state, regValueSized, bitSize); status != StatusCode::success)
            {
                return status;
            }

            ar.dec(regCount32);
            ar.jnz(lblLoop);
        }

        if (nestingLevel > 0)
        {
            if (auto status = pushToStack(state, regFrameSized, bitSize); status != StatusCode::success)
            {
                return status;
            }
        }

        ar.mov(regBpSized, regFrameSized);
        if (allocSize != 0)
        {
            ar.sub(regSp, Imm(allocSize));
        }

        ar.add(x86::qword_ptr(state.regCtx, ctxIpInfo.offset), Imm(instr.decoded.length));
        ar.mov(state.regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static void adjustStringRegs(GeneratorState& state, std::initializer_list<Reg> regs, std::int32_t byteSize)
    {
        auto& ar = state.assembler;
        const auto ctxFlagsInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RFLAGS);

        const auto lblDec = ar.createLabel();
        const auto lblCont = ar.createLabel();

        ar.bt(x86::dword_ptr(state.regCtx, ctxFlagsInfo.offset), Imm(10));
        ar.jc(lblDec);

        for (const auto reg : regs)
        {
            ar.add(reg, Imm(byteSize));
        }
        ar.jmp(lblCont);

        ar.bind(lblDec);
        for (const auto reg : regs)
        {
            ar.sub(reg, Imm(byteSize));
        }

        ar.bind(lblCont);
    }

    static Mem getStringBufferMem(GeneratorState& state, std::int32_t bitSize)
    {
        Mem bufferMem{};
        bufferMem.base = state.regStackFrame;
        bufferMem.disp = getMemoryRWArea(state);
        bufferMem.bitSize = bitSize;
        return bufferMem;
    }

    static StatusCode generateHandlerMov(GeneratorState& state, const DecodedInstruction& instr)
    {
        const auto& dst = instr.operands[0];
        const auto& src = instr.operands[1];
        if (src.type != ZYDIS_OPERAND_TYPE_REGISTER || !isSegmentRegister(src.reg.value))
        {
            return generateHandlerGeneric(state, instr);
        }

        // Load the selector from the current guest thread, including on cache hits.
        auto& ar = state.assembler;
        const auto selector = getSegmentSelectorMem(state, src.reg.value);

        if (dst.type == ZYDIS_OPERAND_TYPE_REGISTER)
        {
            const auto reg = getRemappedReg(state, dst.reg.value);
            if (dst.size == 16)
                ar.mov(x86::changeRegSize(reg, 16), selector);
            else
                ar.movzx(x86::changeRegSize(reg, 32), selector);
        }
        else
        {
            const auto opDst = loadOperand(state, instr, 0);
            if (opDst.hasError())
            {
                return opDst.getError();
            }

            const auto regTemp = allocateGpReg(state);
            if (regTemp.hasError())
            {
                return regTemp.getError();
            }

            const auto regTemp16 = x86::changeRegSize(*regTemp, 16);
            ar.mov(regTemp16, selector);
            ar.mov(*opDst, regTemp16);
            releaseGpReg(state, *regTemp);

            if (auto status = handleMemoryWrites(state, instr); status != StatusCode::success)
            {
                return status;
            }
        }

        const auto ip = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        ar.add(x86::qword_ptr(state.regCtx, ip.offset), Imm(instr.decoded.length));
        ar.mov(state.regStatus, Imm(StatusCode::success));
        return StatusCode::success;
    }

    static StatusCode generateHandlerGather(GeneratorState& state, const DecodedInstruction& instr)
    {
        if (instr.decoded.operand_count_visible != 3)
        {
            return StatusCode::invalidInstruction;
        }

        const auto& opDst = instr.operands[0];
        const auto& opMem = instr.operands[1];
        const auto& opMask = instr.operands[2];
        if (opDst.type != ZYDIS_OPERAND_TYPE_REGISTER || opMem.type != ZYDIS_OPERAND_TYPE_MEMORY
            || opMem.mem.type != ZYDIS_MEMOP_TYPE_VSIB || (opMem.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0
            || opMask.type != ZYDIS_OPERAND_TYPE_REGISTER || !Reg{ opMask.reg.value }.isSimdFamily())
        {
            return StatusCode::invalidInstruction;
        }

        if (opDst.reg.value == opMask.reg.value || opDst.reg.value == opMem.mem.index || opMask.reg.value == opMem.mem.index)
        {
            return StatusCode::exceptionInvalidOpcode;
        }

        const auto mnemonic = instr.decoded.mnemonic;
        const bool qwordIndex = (instr.decoded.opcode & 1) != 0;
        const std::int32_t indexSize = qwordIndex ? 8 : 4;
        const std::int32_t elementSize = opMem.size / 8;
        const bool qwordElement = elementSize == 8;
        const std::int32_t indexBits = ZydisRegisterGetWidth(state.mode, opMem.mem.index);
        const std::int32_t count = opDst.element_count;

        auto& ar = state.assembler;
        const auto frame = state.regStackFrame;
        const auto area = getMemoryRWArea(state);
        const auto elementArea = area;
        const auto indexArea = area + 64;
        const auto offsetArea = area + 128;

        const auto regDst = getRemappedReg(state, opDst.reg.value);
        const auto regMask = getRemappedReg(state, opMask.reg.value);
        const auto regIndex = getRemappedReg(state, opMem.mem.index);
        const auto regBase = getRemappedReg(state, opMem.mem.base);

        const auto allocateTemp = [&]() -> Result<Reg> {
            for (const auto reg : { x86::rbx, x86::rsi, x86::rdi, x86::r14, x86::r15, x86::rbp })
            {
                if (std::ranges::contains(state.freeGpRegs, reg))
                {
                    return allocateGpReg(state, reg);
                }
            }
            return allocateGpReg(state);
        };

        const auto regBits = allocateTemp();
        if (regBits.hasError())
        {
            return regBits.getError();
        }
        const auto regCounter = allocateTemp();
        if (regCounter.hasError())
        {
            return regCounter.getError();
        }
        const auto regIndexValue = allocateTemp();
        if (regIndexValue.hasError())
        {
            return regIndexValue.getError();
        }
        const auto regOffsets = allocateSimdReg(state);
        if (regOffsets.hasError())
        {
            return regOffsets.getError();
        }

        const auto bits32 = x86::changeRegSize(*regBits, 32);
        const auto counter32 = x86::changeRegSize(*regCounter, 32);
        const auto offsets = x86::changeRegSize(*regOffsets, indexBits);

        ar.vmovups(x86::ptr(indexBits, frame, indexArea), regIndex);
        for (std::int32_t i = 0; i < count; ++i)
        {
            ar.mov(x86::ptr(indexSize * 8, frame, offsetArea + i * indexSize), Imm(i * elementSize));
        }

        ar.emit(
            Instruction{ qwordElement ? ZYDIS_MNEMONIC_VMOVMSKPD : ZYDIS_MNEMONIC_VMOVMSKPS,
                         { bits32, regMask },
                         { ZYDIS_OPERAND_ACTION_WRITE, ZYDIS_OPERAND_ACTION_READ },
                         { ZYDIS_OPERAND_VISIBILITY_EXPLICIT, ZYDIS_OPERAND_VISIBILITY_EXPLICIT } });
        ar.xor_(counter32, counter32);

        const auto lblLoop = ar.createLabel();
        const auto lblNext = ar.createLabel();
        ar.bind(lblLoop);
        ar.bt(bits32, counter32);
        ar.jae(lblNext);

        Mem indexElement{};
        indexElement.bitSize = static_cast<std::uint16_t>(indexSize * 8);
        indexElement.base = frame;
        indexElement.index = *regCounter;
        indexElement.scale = static_cast<std::uint8_t>(indexSize);
        indexElement.disp = indexArea;
        if (qwordIndex)
        {
            ar.mov(*regIndexValue, indexElement);
        }
        else
        {
            ar.movsxd(*regIndexValue, indexElement);
        }

        {
            CallSaveRestore callSave(state);
            callSave.saveRaxIfNeeded();
            callSave.saveRegsForCall();

            Mem address{};
            address.base = regBase;
            address.index = regBase.isValid() && ZydisRegisterGetClass(regBase.value) == ZYDIS_REGCLASS_GPR32
                ? x86::changeRegSize(*regIndexValue, 32)
                : *regIndexValue;
            address.scale = opMem.mem.scale;
            address.disp = opMem.mem.disp.value;
            address.seg = x86::Seg{ opMem.mem.segment };
            emitGuestAddressCalc(state, x86::rdx, address);

            Mem element{};
            element.bitSize = 64;
            element.base = frame;
            element.index = *regCounter;
            element.scale = static_cast<std::uint8_t>(elementSize);
            element.disp = elementArea;
            ar.lea(x86::r8, element);
            ar.mov(x86::rcx, state.regCtx);
            ar.mov(x86::r9, Imm(elementSize));

            ar.lea(x86::rsp, x86::qword_ptr(x86::rsp, -32));
            ar.mov(x86::rax, Imm(&memory::read));
            ar.call(x86::rax);
            ar.lea(x86::rsp, x86::qword_ptr(x86::rsp, 32));

            callSave.restore();
        }

        ar.test(state.regStatus, state.regStatus);
        ar.jnz(state.lblExitFailure);

        ar.bind(lblNext);
        ar.add(counter32, Imm(1));
        ar.cmp(counter32, Imm(count));
        ar.jb(lblLoop);

        ar.vmovups(offsets, x86::ptr(indexBits, frame, offsetArea));

        Mem gatherMem{};
        gatherMem.bitSize = static_cast<std::uint16_t>(elementSize * 8);
        gatherMem.base = frame;
        gatherMem.index = offsets;
        gatherMem.scale = 1;
        gatherMem.disp = elementArea;
        ar.emit(
            Instruction{
                mnemonic,
                { regDst, gatherMem, regMask },
                { ZYDIS_OPERAND_ACTION_READ_CONDWRITE, ZYDIS_OPERAND_ACTION_READ, ZYDIS_OPERAND_ACTION_READWRITE },
                { ZYDIS_OPERAND_VISIBILITY_EXPLICIT, ZYDIS_OPERAND_VISIBILITY_EXPLICIT, ZYDIS_OPERAND_VISIBILITY_EXPLICIT } });

        releaseGpReg(state, *regBits);
        releaseGpReg(state, *regCounter);
        releaseGpReg(state, *regIndexValue);

        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        ar.add(x86::qword_ptr(state.regCtx, ctxIpInfo.offset), Imm(instr.decoded.length));
        ar.mov(state.regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static StatusCode generateHandlerIret(GeneratorState& state, const DecodedInstruction& instr)
    {
        const ZydisDecodedOperand* frameOp = nullptr;
        for (std::size_t i = 0; i < instr.decoded.operand_count; ++i)
        {
            if (instr.operands[i].type == ZYDIS_OPERAND_TYPE_MEMORY)
            {
                frameOp = &instr.operands[i];
            }
        }
        if (frameOp == nullptr || frameOp->size % 5 != 0)
        {
            return StatusCode::invalidInstruction;
        }

        auto& ar = state.assembler;
        const auto baseReg = state.regCtx;
        const auto width = static_cast<std::int32_t>(frameOp->size / 5);
        const auto slotSize = width / 8;
        const auto regSp = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_ESP));
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        const auto ctxFlagsInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RFLAGS);

        Mem frame{};
        frame.base = regSp;
        frame.bitSize = frameOp->size;
        if (auto status = performMemoryRead(state, frame, frame.bitSize); status != StatusCode::success)
        {
            return status;
        }

        const auto buffer = getMemoryRWArea(state);
        const auto slotMem = [&](std::int32_t index, std::int32_t bitSize) {
            return x86::ptr(bitSize, state.regStackFrame, buffer + index * slotSize);
        };

        sfl::static_vector<Reg, 4> temps;
        for (std::size_t i = 0; i < 4; ++i)
        {
            const auto reg = allocateGpReg(state);
            if (reg.hasError())
            {
                return reg.getError();
            }
            temps.push_back(*reg);
        }
        const auto regValue = temps[0];
        const auto regImage = x86::changeRegSize(temps[1], 32);
        const auto regFlags = x86::changeRegSize(temps[2], 32);
        const auto regMask = x86::changeRegSize(temps[3], 32);
        const auto value32 = x86::changeRegSize(regValue, 32);

        const auto loadSlot = [&](Reg dst, std::int32_t index) {
            if (width == 64)
            {
                ar.mov(x86::changeRegSize(dst, 64), slotMem(index, 64));
            }
            else if (width == 32)
            {
                ar.mov(x86::changeRegSize(dst, 32), slotMem(index, 32));
            }
            else
            {
                ar.movzx(x86::changeRegSize(dst, 32), slotMem(index, 16));
            }
        };

        const auto lblGp = ar.createLabel();
        for (const std::int32_t index : { 1, 4 })
        {
            ar.movzx(value32, slotMem(index, 16));
            ar.and_(value32, Imm(3));
            ar.cmp(value32, Imm(3));
            ar.jnz(lblGp);
        }

        constexpr std::uint32_t kIretFlags = ZYDIS_CPUFLAG_CF | ZYDIS_CPUFLAG_PF | ZYDIS_CPUFLAG_AF | ZYDIS_CPUFLAG_ZF
            | ZYDIS_CPUFLAG_SF | ZYDIS_CPUFLAG_TF | ZYDIS_CPUFLAG_DF | ZYDIS_CPUFLAG_OF | ZYDIS_CPUFLAG_NT | ZYDIS_CPUFLAG_RF
            | ZYDIS_CPUFLAG_AC | ZYDIS_CPUFLAG_ID;
        const std::uint32_t flagsMask = width == 16 ? (kIretFlags & 0xFFFF) : kIretFlags;

        const auto lblNoIf = ar.createLabel();
        loadSlot(regImage, 2);
        ar.mov(regFlags, x86::dword_ptr(baseReg, ctxFlagsInfo.offset));
        ar.mov(regMask, Imm(flagsMask));
        ar.mov(value32, regFlags);
        ar.and_(value32, Imm(0x3000));
        ar.cmp(value32, Imm(0x3000));
        ar.jnz(lblNoIf);
        ar.or_(regMask, Imm(static_cast<std::int32_t>(ZYDIS_CPUFLAG_IF)));
        ar.bind(lblNoIf);
        ar.and_(regImage, regMask);
        ar.not_(regMask);
        ar.and_(regFlags, regMask);
        ar.or_(regFlags, regImage);
        ar.mov(x86::dword_ptr(baseReg, ctxFlagsInfo.offset), regFlags);

        for (const auto [seg, index] : { std::pair{ ZYDIS_REGISTER_CS, 1 }, std::pair{ ZYDIS_REGISTER_SS, 4 } })
        {
            ar.movzx(value32, slotMem(index, 16));
            ar.mov(getSegmentSelectorMem(state, seg), x86::changeRegSize(regValue, 16));
        }

        loadSlot(regValue, 0);
        ar.mov(x86::qword_ptr(baseReg, ctxIpInfo.offset), regValue);
        loadSlot(regSp, 3);

        for (const auto reg : temps)
        {
            releaseGpReg(state, reg);
        }

        ar.mov(state.regStatus, Imm(StatusCode::success));
        emitFaultPath(state, lblGp, StatusCode::exceptionGeneralProtection);

        return StatusCode::success;
    }

    static constexpr std::array<ZydisRegister, 8> kPushAllRegs32 = {
        ZYDIS_REGISTER_EAX, ZYDIS_REGISTER_ECX, ZYDIS_REGISTER_EDX, ZYDIS_REGISTER_EBX,
        ZYDIS_REGISTER_ESP, ZYDIS_REGISTER_EBP, ZYDIS_REGISTER_ESI, ZYDIS_REGISTER_EDI,
    };

    static constexpr std::array<ZydisRegister, 8> kPushAllRegs16 = {
        ZYDIS_REGISTER_AX, ZYDIS_REGISTER_CX, ZYDIS_REGISTER_DX, ZYDIS_REGISTER_BX,
        ZYDIS_REGISTER_SP, ZYDIS_REGISTER_BP, ZYDIS_REGISTER_SI, ZYDIS_REGISTER_DI,
    };

    static StatusCode generateHandlerPushAll(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;
        const auto width = static_cast<std::int32_t>(instr.decoded.operand_width);
        const auto slotSize = width / 8;
        const auto frameSize = slotSize * 8;
        const auto& regs = width == 16 ? kPushAllRegs16 : kPushAllRegs32;
        const auto buffer = getMemoryRWArea(state);
        const auto regSp = getRemappedReg(state, ZYDIS_REGISTER_ESP);

        for (std::size_t i = 0; i < regs.size(); ++i)
        {
            const auto slot = static_cast<std::int32_t>(regs.size() - 1 - i) * slotSize;
            ar.mov(x86::ptr(width, state.regStackFrame, buffer + slot), getRemappedReg(state, regs[i]));
        }

        Mem frame{};
        frame.base = regSp;
        frame.disp = -frameSize;
        frame.bitSize = static_cast<std::uint16_t>(frameSize * 8);
        if (auto status = performBufferWrite(state, frame, frame.bitSize); status != StatusCode::success)
        {
            return status;
        }

        ar.sub(regSp, Imm(frameSize));

        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        ar.add(x86::qword_ptr(state.regCtx, ctxIpInfo.offset), Imm(instr.decoded.length));
        ar.mov(state.regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static StatusCode generateHandlerPopAll(GeneratorState& state, const DecodedInstruction& instr)
    {
        auto& ar = state.assembler;
        const auto width = static_cast<std::int32_t>(instr.decoded.operand_width);
        const auto slotSize = width / 8;
        const auto frameSize = slotSize * 8;
        const auto& regs = width == 16 ? kPushAllRegs16 : kPushAllRegs32;
        const auto buffer = getMemoryRWArea(state);
        const auto regSp = getRemappedReg(state, ZYDIS_REGISTER_ESP);

        Mem frame{};
        frame.base = regSp;
        frame.bitSize = static_cast<std::uint16_t>(frameSize * 8);
        if (auto status = performMemoryRead(state, frame, frame.bitSize); status != StatusCode::success)
        {
            return status;
        }

        for (std::size_t i = 0; i < regs.size(); ++i)
        {
            if (ZydisRegisterGetLargestEnclosing(state.mode, regs[i]) == ZYDIS_REGISTER_ESP)
            {
                continue;
            }
            const auto slot = static_cast<std::int32_t>(regs.size() - 1 - i) * slotSize;
            ar.mov(getRemappedReg(state, regs[i]), x86::ptr(width, state.regStackFrame, buffer + slot));
        }

        ar.add(regSp, Imm(frameSize));

        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        ar.add(x86::qword_ptr(state.regCtx, ctxIpInfo.offset), Imm(instr.decoded.length));
        ar.mov(state.regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static StatusCode generateHandlerMovs(GeneratorState& state, const DecodedInstruction& instr)
    {
        if (instr.decoded.operand_count_visible != 0)
        {
            return generateHandlerGeneric(state, instr);
        }

        auto& ar = state.assembler;

        const auto baseReg = state.regCtx;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        const auto regStatus = state.regStatus;

        const auto regSi = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_ESI));
        const auto regDi = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_EDI));

        const auto bitSize = instr.decoded.operand_width;
        const auto byteSize = bitSize / 8;

        const auto regTemp = allocateGpReg(state);
        if (regTemp.hasError())
        {
            return regTemp.getError();
        }
        const auto sizedTemp = x86::changeRegSize(*regTemp, bitSize);

        const bool hasRep = (instr.decoded.attributes & ZYDIS_ATTRIB_HAS_REP) != 0;

        Label lblEnd, lblLoop;
        if (hasRep)
        {
            const auto regCx = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_ECX));

            lblEnd = ar.createLabel();
            lblLoop = ar.createLabel();

            ar.test(regCx, regCx);
            ar.jz(lblEnd);

            ar.bind(lblLoop);
        }

        Mem memSrc{};
        memSrc.base = regSi;
        memSrc.seg = getStringSourceSegment(state, instr);
        memSrc.bitSize = bitSize;

        if (auto status = performMemoryRead(state, memSrc, bitSize); status != StatusCode::success)
        {
            return status;
        }

        ar.mov(sizedTemp, getStringBufferMem(state, bitSize));

        Mem memDst{};
        memDst.base = regDi;
        memDst.bitSize = bitSize;

        if (auto status = performMemoryWrite(state, memDst, sizedTemp, bitSize); status != StatusCode::success)
        {
            return status;
        }

        adjustStringRegs(state, { regSi, regDi }, byteSize);

        if (hasRep)
        {
            const auto regCx = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_ECX));
            ar.dec(regCx);
            ar.jnz(lblLoop);

            ar.bind(lblEnd);
        }

        ar.add(x86::qword_ptr(baseReg, ctxIpInfo.offset), Imm(instr.decoded.length));
        ar.mov(regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static StatusCode generateHandlerCmps(GeneratorState& state, const DecodedInstruction& instr)
    {
        if (instr.decoded.operand_count_visible != 0)
        {
            return generateHandlerGeneric(state, instr);
        }

        if ((instr.decoded.attributes & (ZYDIS_ATTRIB_HAS_REPE | ZYDIS_ATTRIB_HAS_REPNE)) != 0)
        {
            return StatusCode::invalidInstruction;
        }

        auto& ar = state.assembler;

        const auto baseReg = state.regCtx;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        const auto regStatus = state.regStatus;

        const auto regSi = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_ESI));
        const auto regDi = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_EDI));

        const auto bitSize = instr.decoded.operand_width;
        const auto byteSize = bitSize / 8;

        const auto regTemp = allocateGpReg(state);
        if (regTemp.hasError())
        {
            return regTemp.getError();
        }
        const auto sizedTemp = x86::changeRegSize(*regTemp, bitSize);

        Mem memSrc{};
        memSrc.base = regSi;
        memSrc.seg = getStringSourceSegment(state, instr);
        memSrc.bitSize = bitSize;

        if (auto status = performMemoryRead(state, memSrc, bitSize); status != StatusCode::success)
        {
            return status;
        }

        ar.mov(sizedTemp, getStringBufferMem(state, bitSize));

        Mem memDst{};
        memDst.base = regDi;
        memDst.bitSize = bitSize;

        if (auto status = performMemoryRead(state, memDst, bitSize); status != StatusCode::success)
        {
            return status;
        }

        loadReadFlags(state, instr);
        ar.cmp(sizedTemp, getStringBufferMem(state, bitSize));
        if (auto status = storeModifiedFlags(state, instr); status != StatusCode::success)
        {
            return status;
        }
        ar.cld();

        adjustStringRegs(state, { regSi, regDi }, byteSize);

        ar.add(x86::qword_ptr(baseReg, ctxIpInfo.offset), Imm(instr.decoded.length));
        ar.mov(regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static StatusCode generateHandlerScas(GeneratorState& state, const DecodedInstruction& instr)
    {
        if ((instr.decoded.attributes & (ZYDIS_ATTRIB_HAS_REPE | ZYDIS_ATTRIB_HAS_REPNE)) != 0)
        {
            return StatusCode::invalidInstruction;
        }

        auto& ar = state.assembler;

        const auto baseReg = state.regCtx;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);
        const auto regStatus = state.regStatus;

        const auto regDi = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_EDI));
        const auto regAx = getRemappedReg(state, ZydisRegisterGetLargestEnclosing(state.mode, ZYDIS_REGISTER_EAX));

        const auto bitSize = instr.decoded.operand_width;
        const auto byteSize = bitSize / 8;

        const auto sizedAx = x86::changeRegSize(regAx, bitSize);

        Mem memDst{};
        memDst.base = regDi;
        memDst.bitSize = bitSize;

        if (auto status = performMemoryRead(state, memDst, bitSize); status != StatusCode::success)
        {
            return status;
        }

        loadReadFlags(state, instr);
        ar.cmp(sizedAx, getStringBufferMem(state, bitSize));
        if (auto status = storeModifiedFlags(state, instr); status != StatusCode::success)
        {
            return status;
        }
        ar.cld();

        adjustStringRegs(state, { regDi }, byteSize);

        ar.add(x86::qword_ptr(baseReg, ctxIpInfo.offset), Imm(instr.decoded.length));
        ar.mov(regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static StatusCode generateHandlerCpuid(GeneratorState& state, const DecodedInstruction& instr)
    {
        if (state.cpuModel == CpuModel::host)
        {
            return generateHandlerGeneric(state, instr);
        }

        auto& ar = state.assembler;
        const auto ctxIpInfo = getContextRegInfo(state.mode, ZYDIS_REGISTER_RIP);

        {
            CallSaveRestore callSave(state);

            callSave.saveRaxIfNeeded();
            callSave.saveRegsForCall();

            ar.mov(x86::rcx, state.regCtx);

            ar.lea(x86::rsp, x86::qword_ptr(x86::rsp, -32));
            ar.mov(x86::rax, Imm(&models::cpuidHandler));
            ar.call(x86::rax);
            ar.lea(x86::rsp, x86::qword_ptr(x86::rsp, 32));

            callSave.restore();
        }

        state.exitSyncRegs = false;

        ar.test(state.regStatus, state.regStatus);
        ar.jnz(state.lblExitFailure);

        ar.add(x86::qword_ptr(state.regCtx, ctxIpInfo.offset), Imm(instr.decoded.length));
        ar.mov(state.regStatus, Imm(StatusCode::success));

        return StatusCode::success;
    }

    static constexpr auto kBodyHandlers = std::invoke([]() {
        //
        std::array<BodyGeneratorHandler, ZYDIS_MNEMONIC_MAX_VALUE + 1> handlers{};

        // By default we use the generic handler.
        std::ranges::fill(handlers, generateHandlerGeneric);

        const auto assignHandler = [&](ZydisMnemonic mnemonic, BodyGeneratorHandler handler) {
            handlers[static_cast<std::size_t>(mnemonic)] = handler;
        };

        // Specific handlers.
        assignHandler(ZYDIS_MNEMONIC_NOP, generateHandlerNop);
        assignHandler(ZYDIS_MNEMONIC_PREFETCH, generateHandlerNop);
        assignHandler(ZYDIS_MNEMONIC_PREFETCHIT0, generateHandlerNop);
        assignHandler(ZYDIS_MNEMONIC_PREFETCHIT1, generateHandlerNop);
        assignHandler(ZYDIS_MNEMONIC_PREFETCHNTA, generateHandlerNop);
        assignHandler(ZYDIS_MNEMONIC_PREFETCHRST2, generateHandlerNop);
        assignHandler(ZYDIS_MNEMONIC_PREFETCHT0, generateHandlerNop);
        assignHandler(ZYDIS_MNEMONIC_PREFETCHT1, generateHandlerNop);
        assignHandler(ZYDIS_MNEMONIC_PREFETCHT2, generateHandlerNop);
        assignHandler(ZYDIS_MNEMONIC_PREFETCHW, generateHandlerNop);
        assignHandler(ZYDIS_MNEMONIC_PREFETCHWT1, generateHandlerNop);
        assignHandler(ZYDIS_MNEMONIC_DIV, generateHandlerDiv);
        assignHandler(ZYDIS_MNEMONIC_IDIV, generateHandlerIdiv);

        assignHandler(ZYDIS_MNEMONIC_CPUID, generateHandlerCpuid);

        assignHandler(ZYDIS_MNEMONIC_PUSHF, generateHandlerPushFlags);
        assignHandler(ZYDIS_MNEMONIC_PUSHFD, generateHandlerPushFlags);
        assignHandler(ZYDIS_MNEMONIC_PUSHFQ, generateHandlerPushFlags);

        assignHandler(ZYDIS_MNEMONIC_POPF, generateHandlerPopFlags);
        assignHandler(ZYDIS_MNEMONIC_POPFD, generateHandlerPopFlags);
        assignHandler(ZYDIS_MNEMONIC_POPFQ, generateHandlerPopFlags);

        assignHandler(ZYDIS_MNEMONIC_PUSHA, generateHandlerPushAll);
        assignHandler(ZYDIS_MNEMONIC_PUSHAD, generateHandlerPushAll);
        assignHandler(ZYDIS_MNEMONIC_POPA, generateHandlerPopAll);
        assignHandler(ZYDIS_MNEMONIC_POPAD, generateHandlerPopAll);

        assignHandler(ZYDIS_MNEMONIC_CALL, generateHandlerCall);
        assignHandler(ZYDIS_MNEMONIC_RET, generateHandlerRet);
        assignHandler(ZYDIS_MNEMONIC_IRET, generateHandlerIret);
        assignHandler(ZYDIS_MNEMONIC_IRETD, generateHandlerIret);
        assignHandler(ZYDIS_MNEMONIC_IRETQ, generateHandlerIret);

        assignHandler(ZYDIS_MNEMONIC_PUSH, generateHandlerPush);
        assignHandler(ZYDIS_MNEMONIC_POP, generateHandlerPop);

        assignHandler(ZYDIS_MNEMONIC_JMP, generateHandlerJmp);

        assignHandler(ZYDIS_MNEMONIC_LOOP, generateHandlerLoop);
        assignHandler(ZYDIS_MNEMONIC_LOOPE, generateHandlerLoop);
        assignHandler(ZYDIS_MNEMONIC_LOOPNE, generateHandlerLoop);
        assignHandler(ZYDIS_MNEMONIC_JCXZ, generateHandlerLoop);
        assignHandler(ZYDIS_MNEMONIC_JECXZ, generateHandlerLoop);
        assignHandler(ZYDIS_MNEMONIC_JRCXZ, generateHandlerLoop);

        assignHandler(ZYDIS_MNEMONIC_JO, generateHandlerJcc<ZYDIS_MNEMONIC_CMOVO>);
        assignHandler(ZYDIS_MNEMONIC_JNO, generateHandlerJcc<ZYDIS_MNEMONIC_CMOVNO>);

        assignHandler(ZYDIS_MNEMONIC_JB, generateHandlerJcc<ZYDIS_MNEMONIC_CMOVB>);
        assignHandler(ZYDIS_MNEMONIC_JNB, generateHandlerJcc<ZYDIS_MNEMONIC_CMOVNB>);

        assignHandler(ZYDIS_MNEMONIC_JZ, generateHandlerJcc<ZYDIS_MNEMONIC_CMOVZ>);
        assignHandler(ZYDIS_MNEMONIC_JNZ, generateHandlerJcc<ZYDIS_MNEMONIC_CMOVNZ>);

        assignHandler(ZYDIS_MNEMONIC_JBE, generateHandlerJcc<ZYDIS_MNEMONIC_CMOVBE>);
        assignHandler(ZYDIS_MNEMONIC_JNBE, generateHandlerJcc<ZYDIS_MNEMONIC_CMOVNBE>);

        assignHandler(ZYDIS_MNEMONIC_JS, generateHandlerJcc<ZYDIS_MNEMONIC_CMOVS>);
        assignHandler(ZYDIS_MNEMONIC_JNS, generateHandlerJcc<ZYDIS_MNEMONIC_CMOVNS>);

        assignHandler(ZYDIS_MNEMONIC_JP, generateHandlerJcc<ZYDIS_MNEMONIC_CMOVP>);
        assignHandler(ZYDIS_MNEMONIC_JNP, generateHandlerJcc<ZYDIS_MNEMONIC_CMOVNP>);

        assignHandler(ZYDIS_MNEMONIC_JL, generateHandlerJcc<ZYDIS_MNEMONIC_CMOVL>);
        assignHandler(ZYDIS_MNEMONIC_JNL, generateHandlerJcc<ZYDIS_MNEMONIC_CMOVNL>);

        assignHandler(ZYDIS_MNEMONIC_JLE, generateHandlerJcc<ZYDIS_MNEMONIC_CMOVLE>);
        assignHandler(ZYDIS_MNEMONIC_JNLE, generateHandlerJcc<ZYDIS_MNEMONIC_CMOVNLE>);

        assignHandler(ZYDIS_MNEMONIC_LODSB, generateHandlerLods);
        assignHandler(ZYDIS_MNEMONIC_LODSW, generateHandlerLods);
        assignHandler(ZYDIS_MNEMONIC_LODSD, generateHandlerLods);
        assignHandler(ZYDIS_MNEMONIC_LODSQ, generateHandlerLods);

        assignHandler(ZYDIS_MNEMONIC_STOSB, generateHandlerStos);
        assignHandler(ZYDIS_MNEMONIC_STOSW, generateHandlerStos);
        assignHandler(ZYDIS_MNEMONIC_STOSD, generateHandlerStos);
        assignHandler(ZYDIS_MNEMONIC_STOSQ, generateHandlerStos);

        assignHandler(ZYDIS_MNEMONIC_BT, generateHandlerBitTest);
        assignHandler(ZYDIS_MNEMONIC_BTS, generateHandlerBitTest);
        assignHandler(ZYDIS_MNEMONIC_BTR, generateHandlerBitTest);
        assignHandler(ZYDIS_MNEMONIC_BTC, generateHandlerBitTest);

        assignHandler(ZYDIS_MNEMONIC_LEAVE, generateHandlerLeave);
        assignHandler(ZYDIS_MNEMONIC_ENTER, generateHandlerEnter);

        assignHandler(ZYDIS_MNEMONIC_LDMXCSR, generateHandlerLdmxcsr);
        assignHandler(ZYDIS_MNEMONIC_VLDMXCSR, generateHandlerLdmxcsr);

        assignHandler(ZYDIS_MNEMONIC_RDFSBASE, generateHandlerReadSegmentBase);
        assignHandler(ZYDIS_MNEMONIC_RDGSBASE, generateHandlerReadSegmentBase);
        assignHandler(ZYDIS_MNEMONIC_WRFSBASE, generateHandlerWriteSegmentBase);
        assignHandler(ZYDIS_MNEMONIC_WRGSBASE, generateHandlerWriteSegmentBase);
        assignHandler(ZYDIS_MNEMONIC_STMXCSR, generateHandlerStmxcsr);
        assignHandler(ZYDIS_MNEMONIC_VSTMXCSR, generateHandlerStmxcsr);

        assignHandler(ZYDIS_MNEMONIC_FXSAVE, generateHandlerFxsave);
        assignHandler(ZYDIS_MNEMONIC_FXSAVE64, generateHandlerFxsave);
        assignHandler(ZYDIS_MNEMONIC_FXRSTOR, generateHandlerFxsave);
        assignHandler(ZYDIS_MNEMONIC_FXRSTOR64, generateHandlerFxsave);

        assignHandler(ZYDIS_MNEMONIC_MOV, generateHandlerMov);
        assignHandler(ZYDIS_MNEMONIC_MOVSB, generateHandlerMovs);
        assignHandler(ZYDIS_MNEMONIC_MOVSW, generateHandlerMovs);
        assignHandler(ZYDIS_MNEMONIC_MOVSD, generateHandlerMovs);
        assignHandler(ZYDIS_MNEMONIC_MOVSQ, generateHandlerMovs);

        assignHandler(ZYDIS_MNEMONIC_CMPSB, generateHandlerCmps);
        assignHandler(ZYDIS_MNEMONIC_CMPSW, generateHandlerCmps);
        assignHandler(ZYDIS_MNEMONIC_CMPSD, generateHandlerCmps);
        assignHandler(ZYDIS_MNEMONIC_CMPSQ, generateHandlerCmps);

        assignHandler(ZYDIS_MNEMONIC_SCASB, generateHandlerScas);
        assignHandler(ZYDIS_MNEMONIC_SCASW, generateHandlerScas);
        assignHandler(ZYDIS_MNEMONIC_SCASD, generateHandlerScas);
        assignHandler(ZYDIS_MNEMONIC_SCASQ, generateHandlerScas);

        return handlers;
    });

    BodyGeneratorHandler getBodyGenerator(const DecodedInstruction& instr)
    {
        if ((instr.decoded.attributes & ZYDIS_ATTRIB_IS_PRIVILEGED) != 0)
        {
            return generateHandlerPrivileged;
        }

        switch (instr.decoded.meta.category)
        {
            case ZYDIS_CATEGORY_INTERRUPT:
                return generateHandlerInterrupt;
            case ZYDIS_CATEGORY_SYSCALL:
                return generateHandlerSystemCall;
            default:
                break;
        }

        for (std::size_t i = 0; i < instr.decoded.operand_count; ++i)
        {
            const auto& op = instr.operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.type == ZYDIS_MEMOP_TYPE_VSIB)
            {
                return generateHandlerGather;
            }
        }

        const auto mnemonic = instr.decoded.mnemonic;
        if (mnemonic <= ZYDIS_MNEMONIC_MAX_VALUE)
        {
            return kBodyHandlers[static_cast<std::size_t>(mnemonic)];
        }
        else
        {
            assert(false);
            return generateHandlerGeneric; // Default handler.
        }
    }

} // namespace zyemu::codegen