#pragma once

#include <array>
#include <cstdint>

namespace zyemu::platform
{

#if !defined(_M_X64) && !defined(__x86_64__)
    static_assert(false, "zyemu requires an x86-64 host");
#endif

#ifdef _WIN32
#    ifdef _MSC_VER
#        define ZYEMU_FASTCALL __fastcall
#    else
#        define ZYEMU_FASTCALL __attribute__((fastcall))
#    endif
#else
#    define ZYEMU_FASTCALL
    static_assert(false, "Unsupported platform");
#endif

    bool supportsSSE2() noexcept;

    bool supportsSSE42() noexcept;

    bool supportsAVX() noexcept;

    bool supportsAVX2() noexcept;

    bool supportsAVX512() noexcept;

    bool supportsPopcnt() noexcept;

    bool supportsBMI1() noexcept;

    bool supportsBMI2() noexcept;

    bool supportsLZCNT() noexcept;

    std::array<std::uint32_t, 4> hostCpuid(std::uint32_t leaf, std::uint32_t subleaf) noexcept;

} // namespace zyemu::platform