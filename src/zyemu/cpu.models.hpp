#pragma once

#include "internal.hpp"

#include <Zydis/Zydis.h>
#include <array>
#include <cstdint>
#include <span>
#include <zyemu/types.hpp>

namespace zyemu::models
{
    inline constexpr std::size_t kModelCount = 6;

    struct CpuidEntry
    {
        std::uint32_t leaf{};
        std::uint32_t subleaf{};
        bool anySubleaf{};
        std::array<std::uint32_t, 4> regs{};
    };

    enum class CpuidOutOfRange : std::uint8_t
    {
        highestBasic,
        zero,
    };

    struct CpuidTable
    {
        std::span<const CpuidEntry> entries;
        std::uint32_t maxBasic{};
        std::uint32_t maxExtended{};
        CpuidOutOfRange outOfRange{};
    };

    extern const CpuidTable kCpuidTables[kModelCount];

    bool isValidModel(CpuModel model);

    std::array<std::uint32_t, 4> cpuid(CpuModel model, std::uint32_t leaf, std::uint32_t subleaf);

    StatusCode ZYEMU_FASTCALL cpuidHandler(detail::ThreadContext& ctx);

    bool isSupported(CpuModel model, const ZydisDecodedInstruction& instr);

    bool isSupportedByHost(const ZydisDecodedInstruction& instr);

    std::uint32_t getMxcsrMask(CpuModel model);

    std::size_t getLegacyBitScanBytes(
        CpuModel model, const ZydisDecodedInstruction& instr, std::span<const std::uint8_t> bytes,
        std::span<std::uint8_t, 15> out);

    bool buildFlagFixup(
        CpuModel model, const ZydisDecodedInstruction& instr, const ZydisDecodedOperand* operands, detail::FlagFixup& fixup);

    std::uint32_t getFixupFlagMask(const detail::FlagFixup& fixup);

} // namespace zyemu::models
