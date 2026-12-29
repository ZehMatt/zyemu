#include "cpu.software.hpp"

#include "cpu.models.hpp"
#include "internal.hpp"
#include "registers.hpp"
#include "thread.hpp"

#include <cstring>
#include <immintrin.h>

#ifdef _MSC_VER
#    include <__msvc_int128.hpp>

using int128 = std::_Signed128;
#endif

namespace zyemu::software
{
    using namespace detail;

    template<typename T> inline T readReg(const detail::ThreadContext& ctx, ZydisRegister reg)
    {
        const auto regInfo = getContextRegInfo(ctx.cpuState->mode, reg);
        if (regInfo.offset == 0 || regInfo.bitSize < 16)
        {
            return 0;
        }

        T value{};
        std::memcpy(&value, reinterpret_cast<const std::byte*>(&ctx) + regInfo.offset, sizeof(value));

        return value;
    }

    template<typename T> inline void writeReg(detail::ThreadContext& ctx, ZydisRegister reg, T value)
    {
        const auto regInfo = getContextRegInfo(ctx.cpuState->mode, reg);

        if (regInfo.offset == 0 || regInfo.bitSize < 16)
        {
            return;
        }

        std::memcpy(reinterpret_cast<std::byte*>(&ctx) + regInfo.offset, &value, sizeof(value));
    }

    // Signed divide AX by r/m8, with result stored in: AL := Quotient, AH := Remainder.
    StatusCode ZYEMU_FASTCALL idiv8(detail::ThreadContext& ctx, int8_t divisor)
    {
        if (divisor == 0)
        {
            return StatusCode::exceptionIntDivideError; // #DE: divide by zero
        }

        const auto dividend = readReg<std::int16_t>(ctx, x86::ax);

        // Perform division in 32-bit space to catch overflow
        const int32_t quotient = dividend / divisor;
        const int32_t remainder = dividend % divisor;

        // Check quotient fits in signed 8-bit
        if (quotient < INT8_MIN || quotient > INT8_MAX)
        {
            return StatusCode::exceptionIntOverflow; // #DE: quotient overflow
        }

        // Write back to AL (quotient) and AH (remainder)
        auto result = static_cast<uint16_t>(
            (static_cast<uint8_t>(remainder) << 8) | // AH
            (static_cast<uint8_t>(quotient))         // AL
        );

        writeReg(ctx, x86::ax, result);

        return StatusCode::success;
    }

    // Signed divide DX:AX by r/m16, with result stored in AX := Quotient, DX := Remainder.
    StatusCode ZYEMU_FASTCALL idiv16(detail::ThreadContext& ctx, int16_t divisor)
    {
        if (divisor == 0)
        {
            return StatusCode::exceptionIntDivideError; // #DE: divide by zero
        }

        // Dividend = DX:AX as signed 32-bit
        const auto ax = readReg<std::uint16_t>(ctx, x86::ax);
        const auto dx = readReg<std::uint16_t>(ctx, x86::dx);

        const int32_t dividend = (static_cast<int32_t>(static_cast<int16_t>(dx)) << 16) | static_cast<uint16_t>(ax);

        const int32_t q = dividend / divisor;
        const int32_t r = dividend % divisor;

        if (q < INT16_MIN || q > INT16_MAX)
        {
            return StatusCode::exceptionIntOverflow;
        }

        writeReg<std::uint16_t>(ctx, x86::ax, static_cast<uint16_t>(q));
        writeReg<std::uint16_t>(ctx, x86::dx, static_cast<uint16_t>(r));

        return StatusCode::success;
    }

    // Signed divide EDX:EAX by r/m32, with result stored in EAX := Quotient, EDX := Remainder.
    StatusCode ZYEMU_FASTCALL idiv32(detail::ThreadContext& ctx, int32_t divisor)
    {
        if (divisor == 0)
        {
            return StatusCode::exceptionIntDivideError; // #DE: divide by zero
        }

        // Dividend is EDX:EAX, a signed 64-bit integer
        const auto eax = readReg<std::uint32_t>(ctx, x86::eax);
        const auto edx = readReg<std::uint32_t>(ctx, x86::edx);

        const int64_t dividend = (static_cast<int64_t>(static_cast<int32_t>(edx)) << 32) | static_cast<uint64_t>(eax);

        const int64_t q = dividend / divisor;
        const int64_t r = dividend % divisor;

        if (q < INT32_MIN || q > INT32_MAX)
        {
            return StatusCode::exceptionIntOverflow;
        }

        // Zero extend to 64-bit registers
        const uint64_t rax = static_cast<uint32_t>(q);
        const uint64_t rdx = static_cast<uint32_t>(r);

        writeReg(ctx, x86::rax, rax);
        writeReg(ctx, x86::rdx, rdx);

        return StatusCode::success;
    }

    // Signed divide RDX:RAX by r/m64, with result stored in RAX := Quotient, RDX := Remainder.
    StatusCode ZYEMU_FASTCALL idiv64(detail::ThreadContext& ctx, int64_t divisor)
    {
        if (divisor == 0)
        {
            return StatusCode::exceptionIntDivideError; // #DE: divide by zero
        }

        const auto rax = readReg<std::uint64_t>(ctx, x86::rax);
        const auto rdx = readReg<std::uint64_t>(ctx, x86::rdx);
        const int128 dividend = (static_cast<int128>(rdx) << 64) | rax;

        const int128 q = dividend / divisor;
        const int128 r = dividend % divisor;

        if (q < INT64_MIN || q > INT64_MAX)
        {
            return StatusCode::exceptionIntOverflow;
        }

        writeReg<std::uint64_t>(ctx, x86::rax, static_cast<uint64_t>(q));
        writeReg<std::uint64_t>(ctx, x86::rdx, static_cast<uint64_t>(r));

        return StatusCode::success;
    }

    std::uint32_t getMxcsrMask()
    {
        static const std::uint32_t mask = []() {
            alignas(16) std::byte area[512]{};
            _fxsave64(area);

            std::uint32_t value{};
            std::memcpy(&value, area + 28, sizeof(value));
            return value != 0 ? value : 0xFFBFu;
        }();
        return mask;
    }

    template<typename T> static void storeField(std::byte* buffer, std::size_t offset, T value)
    {
        std::memcpy(buffer + offset, &value, sizeof(value));
    }

    template<typename T> static T loadField(const std::byte* buffer, std::size_t offset)
    {
        T value{};
        std::memcpy(&value, buffer + offset, sizeof(value));
        return value;
    }

    static std::uint16_t normalizeX87Control(std::uint16_t control)
    {
        return static_cast<std::uint16_t>((control & 0x1F3F) | 0x0040);
    }

    static std::uint32_t getX87Top(std::uint16_t status)
    {
        return (status >> 11) & 7;
    }

    static std::uint16_t classifyX87Reg(const X87State::Reg& reg)
    {
        const auto mantissa = loadField<std::uint64_t>(reg.data(), 0);
        const auto exponent = static_cast<std::uint16_t>(loadField<std::uint16_t>(reg.data(), 8) & 0x7FFF);

        if (exponent == 0x7FFF)
        {
            return 2;
        }
        if (exponent == 0)
        {
            return mantissa == 0 ? 1 : 2;
        }
        return (mantissa >> 63) != 0 ? 0 : 2;
    }

    StatusCode ZYEMU_FASTCALL fxsave(detail::ThreadContext& ctx, std::byte* buffer, std::uint64_t is64)
    {
        const auto& x87 = ctx.x87;

        std::memset(buffer, 0, kFxsaveWrittenSize);

        std::uint8_t abridgedTag{};
        for (std::uint32_t i = 0; i < 8; ++i)
        {
            if (((x87.tag >> (i * 2)) & 3) != 3)
            {
                abridgedTag |= static_cast<std::uint8_t>(1u << i);
            }
        }

        storeField<std::uint16_t>(buffer, 0, normalizeX87Control(x87.control));
        const bool unmaskedException = (x87.status & ~x87.control & 0x3F) != 0;
        const auto status = static_cast<std::uint16_t>((x87.status & ~0x8080) | (unmaskedException ? 0x8080 : 0));
        storeField<std::uint16_t>(buffer, 2, status);
        storeField<std::uint8_t>(buffer, 4, abridgedTag);
        storeField<std::uint16_t>(buffer, 6, static_cast<std::uint16_t>(x87.opcode & 0x7FF));

        if (is64 != 0)
        {
            storeField<std::uint64_t>(buffer, 8, ctx.x87InstrPointer64);
            storeField<std::uint64_t>(buffer, 16, ctx.x87DataPointer64);
        }
        else
        {
            storeField<std::uint32_t>(buffer, 8, x87.instrPointer);
            storeField<std::uint16_t>(buffer, 12, x87.instrSelector);
            storeField<std::uint32_t>(buffer, 16, x87.dataPointer);
            storeField<std::uint16_t>(buffer, 20, x87.dataSelector);
        }

        storeField<std::uint32_t>(buffer, 24, ctx.mxcsr);
        storeField<std::uint32_t>(buffer, 28, models::getMxcsrMask(ctx.cpuState->cpuModel));

        for (std::size_t i = 0; i < 8; ++i)
        {
            std::memcpy(buffer + 32 + i * 16, x87.regs[i].data(), x87.regs[i].size());
        }

        for (std::size_t i = 0; i < 16; ++i)
        {
            std::memcpy(buffer + 160 + i * 16, ctx.zmmRegs[i].data(), 16);
        }

        return StatusCode::success;
    }

    StatusCode ZYEMU_FASTCALL fxrstor(detail::ThreadContext& ctx, const std::byte* buffer, std::uint64_t is64)
    {
        const auto mxcsr = loadField<std::uint32_t>(buffer, 24);
        if ((mxcsr & ~models::getMxcsrMask(ctx.cpuState->cpuModel)) != 0)
        {
            return StatusCode::exceptionGeneralProtection;
        }

        auto& x87 = ctx.x87;

        x87.control = normalizeX87Control(loadField<std::uint16_t>(buffer, 0));
        x87.status = loadField<std::uint16_t>(buffer, 2);
        x87.opcode = static_cast<std::uint16_t>(loadField<std::uint16_t>(buffer, 6) & 0x7FF);

        if (is64 != 0)
        {
            ctx.x87InstrPointer64 = loadField<std::uint64_t>(buffer, 8);
            ctx.x87DataPointer64 = loadField<std::uint64_t>(buffer, 16);
            x87.instrSelector = 0;
            x87.dataSelector = 0;
        }
        else
        {
            ctx.x87InstrPointer64 = loadField<std::uint32_t>(buffer, 8);
            ctx.x87DataPointer64 = loadField<std::uint32_t>(buffer, 16);
            x87.instrSelector = loadField<std::uint16_t>(buffer, 12);
            x87.dataSelector = loadField<std::uint16_t>(buffer, 20);
        }
        x87.instrPointer = static_cast<std::uint32_t>(ctx.x87InstrPointer64);
        x87.dataPointer = static_cast<std::uint32_t>(ctx.x87DataPointer64);

        ctx.mxcsr = mxcsr;

        for (std::size_t i = 0; i < 8; ++i)
        {
            std::memcpy(x87.regs[i].data(), buffer + 32 + i * 16, x87.regs[i].size());
        }

        const auto abridgedTag = loadField<std::uint8_t>(buffer, 4);
        const auto top = getX87Top(x87.status);

        std::uint16_t tag{};
        for (std::uint32_t physical = 0; physical < 8; ++physical)
        {
            std::uint16_t value = 3;
            if ((abridgedTag >> physical) & 1)
            {
                value = classifyX87Reg(x87.regs[(physical - top) & 7]);
            }
            tag |= static_cast<std::uint16_t>(value << (physical * 2));
        }
        x87.tag = tag;

        for (std::size_t i = 0; i < 16; ++i)
        {
            std::memcpy(ctx.zmmRegs[i].data(), buffer + 160 + i * 16, 16);
        }

        return StatusCode::success;
    }

} // namespace zyemu::software