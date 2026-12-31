#pragma once

#include "assembler.hpp"
#include "internal.hpp"
#include "registers.hpp"

#include <Zydis/SharedTypes.h>
#include <bitset>
#include <optional>
#include <sfl/static_flat_map.hpp>
#include <sfl/static_flat_set.hpp>
#include <sfl/static_vector.hpp>
#include <zyemu/types.hpp>

namespace zyemu::codegen
{
    using RegSet = sfl::static_flat_set<Reg, 32>;

    inline constexpr ZydisMachineMode kHostMode = ZYDIS_MACHINE_MODE_LONG_64;

    using RegBits = std::bitset<ZYDIS_REGISTER_MAX_VALUE + 1>;

    inline constexpr Reg kVirtualCtxReg{ static_cast<ZydisRegister>(ZYDIS_REGISTER_MAX_VALUE + 1) };
    inline constexpr Reg kVirtualFrameReg{ static_cast<ZydisRegister>(ZYDIS_REGISTER_MAX_VALUE + 2) };

    struct GeneratorState
    {
        ZydisMachineMode mode{};
        CpuModel cpuModel{};
        x86::Assembler assembler;
        Label lblPrologue{};
        Label lblExit{};
        Label lblExitFailure{};

        Reg regCtx{};
        Reg regStackFrame{};
        Reg regStatus{};

        bool exitSyncRegs{ true };

        bool callsOut{};

        bool needsFrame{};

        // Register allocation state.
        sfl::static_vector<Reg, 16> freeGpRegs{};
        sfl::static_vector<Reg, 16> freeSimdRegs{};
        sfl::static_vector<Reg, 8> freeMmxRegs{};
        RegSet usedGpRegs{};
        RegSet usedSimdRegs{};
        RegSet usedMmxRegs{};

        // Registers as largest used by the instruction.
        RegSet regsIn{};
        RegSet regsOut{};

        RegBits bodyRegs{};

        std::int32_t frameAreaSize{};

        // Size of stack frame.
        std::int32_t stackFrameSize{};

        // Offset in stack where volatile regs are saved.
        std::int32_t volatileRegArea{};

        // Offset of memory spill area.
        std::int32_t memoryRWArea{ -1 };

        std::int32_t x87SaveArea{ -1 };

        std::int32_t x87BufferArea{ -1 };

        std::int32_t mxcsrArea{ -1 };

        std::int32_t fxBufferArea{ -1 };

        // Mapping from instruction to host.
        sfl::static_flat_map<Reg, Reg, 8> regRemap{};

        // Remapped memory to register operand.
        std::array<Reg, ZYDIS_MAX_OPERAND_COUNT> memRegs{};

        sfl::static_vector<std::pair<Reg, Mem>, 2> memWrites{};

        std::optional<detail::FlagFixup> flagFixup{};
    };

    enum class OperandKind
    {
        Invalid,
        Gp,
        Simd,
        Mmx,
        Mm,
        X87,
        Flags,
        Mask,
    };

    struct DecodedInstruction
    {
        std::uint64_t address{};
        ZydisDecodedInstruction decoded{};
        ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
        OperandKind operandKind[ZYDIS_MAX_OPERAND_COUNT]{};
        RegSet regsRead{};
        RegSet regsModified{};
        RegSet regsUsed{};
        std::uint32_t flagsRead{};
        std::uint32_t flagsModified{};
    };

    inline bool isX87Instruction(const DecodedInstruction& instr)
    {
        return instr.decoded.meta.isa_ext == ZYDIS_ISA_EXT_X87;
    }

    inline bool usesX87State(const DecodedInstruction& instr)
    {
        if (isX87Instruction(instr) || instr.decoded.meta.isa_ext == ZYDIS_ISA_EXT_MMX)
        {
            return true;
        }

        for (std::size_t i = 0; i < instr.decoded.operand_count; ++i)
        {
            const auto& op = instr.operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER && ZydisRegisterGetClass(op.reg.value) == ZYDIS_REGCLASS_MMX)
            {
                return true;
            }
        }

        return false;
    }

    inline bool usesMxcsr(const DecodedInstruction& instr)
    {
        switch (instr.decoded.meta.isa_ext)
        {
            case ZYDIS_ISA_EXT_SSE:
            case ZYDIS_ISA_EXT_SSE2:
            case ZYDIS_ISA_EXT_SSE3:
            case ZYDIS_ISA_EXT_SSE4:
            case ZYDIS_ISA_EXT_SSE4A:
            case ZYDIS_ISA_EXT_SSSE3:
            case ZYDIS_ISA_EXT_AVX:
            case ZYDIS_ISA_EXT_AVX2:
            case ZYDIS_ISA_EXT_AVX512EVEX:
            case ZYDIS_ISA_EXT_AVX512VEX:
            case ZYDIS_ISA_EXT_F16C:
            case ZYDIS_ISA_EXT_FMA:
            case ZYDIS_ISA_EXT_FMA4:
            case ZYDIS_ISA_EXT_XOP:
                return true;
            default:
                break;
        }
        return false;
    }

    inline bool isFxsaveFamily(ZydisMnemonic mnemonic)
    {
        switch (mnemonic)
        {
            case ZYDIS_MNEMONIC_FXSAVE:
            case ZYDIS_MNEMONIC_FXSAVE64:
            case ZYDIS_MNEMONIC_FXRSTOR:
            case ZYDIS_MNEMONIC_FXRSTOR64:
                return true;
            default:
                break;
        }
        return false;
    }

    inline bool hasLargeX87MemoryOperand(const DecodedInstruction& instr)
    {
        for (std::size_t i = 0; i < instr.decoded.operand_count; ++i)
        {
            const auto& op = instr.operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.size > 80)
            {
                return true;
            }
        }

        return false;
    }

    using BodyGeneratorHandler = StatusCode (*)(GeneratorState& state, const DecodedInstruction& instr);

    Reg getRemappedReg(GeneratorState& state, Reg reg);

    StatusCode optimize(GeneratorState& state);

    Result<Reg> allocateGpReg(GeneratorState& state, Reg preferredReg = {});
    Result<Reg> allocateSimdReg(GeneratorState& state, Reg preferredReg = {});
    void releaseGpReg(GeneratorState& state, Reg reg);

    Result<detail::CodeCacheFunc> generate(
        detail::CPUState* state, std::uint64_t rip, const detail::InstructionData& instrData);

} // namespace zyemu::codegen