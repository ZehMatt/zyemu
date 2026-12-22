#pragma once

#include "internal.hpp"

namespace zyemu
{
    struct RegInfo
    {
        std::uint16_t offset;
        std::uint16_t bitSize;
        std::uint16_t base;
        std::uint16_t largeBitSize;
    };

    namespace detail
    {
        inline bool isGp8Hi(ZydisRegister reg)
        {
            switch (reg)
            {
                case ZYDIS_REGISTER_AH:
                case ZYDIS_REGISTER_CH:
                case ZYDIS_REGISTER_DH:
                case ZYDIS_REGISTER_BH:
                    return true;
                default:
                    break;
            }
            return false;
        }

    } // namespace detail

    inline RegInfo getContextStatusReg([[maybe_unused]] ZydisMachineMode mode)
    {
        constexpr std::uint16_t byteSize = static_cast<std::uint16_t>(sizeof(StatusCode));
        constexpr std::uint16_t regOffset = offsetof(detail::ThreadContext, status);
        constexpr std::uint16_t regSize = byteSize * 8U; // Convert to bits.

        return RegInfo{
            .offset = regOffset,
            .bitSize = regSize,
            .base = regOffset,
            .largeBitSize = regSize,
        };
    }

    inline RegInfo getContextTID([[maybe_unused]] ZydisMachineMode mode)
    {
        constexpr std::uint16_t byteSize = static_cast<std::uint16_t>(sizeof(ThreadId));
        constexpr std::uint16_t regOffset = offsetof(detail::ThreadContext, tid);
        constexpr std::uint16_t regSize = byteSize * 8U; // Convert to bits.
        return RegInfo{
            .offset = regOffset,
            .bitSize = regSize,
            .base = regOffset,
            .largeBitSize = regSize,
        };
    }

    inline RegInfo getContextRegInfo(ZydisMachineMode mode, ZydisRegister reg)
    {
        const auto getX87WordInfo = [](std::uint16_t fieldOffset) {
            const std::uint16_t regOffset = offsetof(detail::ThreadContext, x87) + fieldOffset;
            return RegInfo{
                .offset = regOffset,
                .bitSize = 16,
                .base = regOffset,
                .largeBitSize = 16,
            };
        };

        switch (reg)
        {
            case ZYDIS_REGISTER_X87CONTROL:
                return getX87WordInfo(offsetof(detail::X87State, control));
            case ZYDIS_REGISTER_X87STATUS:
                return getX87WordInfo(offsetof(detail::X87State, status));
            case ZYDIS_REGISTER_X87TAG:
                return getX87WordInfo(offsetof(detail::X87State, tag));
            case ZYDIS_REGISTER_MXCSR:
                return RegInfo{
                    .offset = offsetof(detail::ThreadContext, mxcsr),
                    .bitSize = 32,
                    .base = offsetof(detail::ThreadContext, mxcsr),
                    .largeBitSize = 32,
                };
            default:
                break;
        }

        const std::uint16_t regSize = ZydisRegisterGetWidth(mode, reg);
        const ZydisRegister largeReg = ZydisRegisterGetLargestEnclosing(mode, reg);
        const std::uint16_t largeBitSize = ZydisRegisterGetWidth(mode, largeReg);
        const std::uint16_t largeByteSize = largeBitSize / 8U;

        const auto getLocalOffset = [](ZydisRegister reg) {
            if (detail::isGp8Hi(reg))
            {
                return 1;
            }
            return 0;
        };

        switch (ZydisRegisterGetClass(largeReg))
        {
            case ZydisRegisterClass::ZYDIS_REGCLASS_GPR8:
            case ZydisRegisterClass::ZYDIS_REGCLASS_GPR16:
            case ZydisRegisterClass::ZYDIS_REGCLASS_GPR32:
            case ZydisRegisterClass::ZYDIS_REGCLASS_GPR64:
            {
                const std::uint16_t baseOffset = offsetof(detail::ThreadContext, gpRegs);
                const std::uint16_t regId = ZydisRegisterGetId(largeReg);
                const std::uint16_t regOffset = baseOffset + (regId * largeByteSize);
                const std::uint16_t regOffsetWithLocal = regOffset + getLocalOffset(reg);

                assert(regOffset - baseOffset < sizeof(detail::ThreadContext::gpRegs));

                return RegInfo{
                    .offset = regOffsetWithLocal,
                    .bitSize = regSize,
                    .base = regOffset,
                    .largeBitSize = largeBitSize,
                };
            }
            case ZydisRegisterClass::ZYDIS_REGCLASS_IP:
            {
                return RegInfo{
                    .offset = offsetof(detail::ThreadContext, rip),
                    .bitSize = regSize,
                    .base = offsetof(detail::ThreadContext, rip),
                    .largeBitSize = largeBitSize,
                };
            }
            case ZydisRegisterClass::ZYDIS_REGCLASS_FLAGS:
            {
                return RegInfo{
                    .offset = offsetof(detail::ThreadContext, flags),
                    .bitSize = regSize,
                    .base = offsetof(detail::ThreadContext, flags),
                    .largeBitSize = largeBitSize,
                };
            }
            case ZydisRegisterClass::ZYDIS_REGCLASS_MMX:
            {
                const std::uint16_t baseOffset = offsetof(detail::ThreadContext, x87) + offsetof(detail::X87State, regs);
                const std::uint16_t regId = ZydisRegisterGetId(reg);
                const std::uint16_t regOffset = baseOffset + (regId * sizeof(detail::X87State::Reg));
                const std::uint16_t regOffsetWithLocal = regOffset;

                assert(regOffset - baseOffset < sizeof(detail::X87State::regs));

                return RegInfo{
                    .offset = regOffsetWithLocal,
                    .bitSize = regSize,
                    .base = regOffset,
                    .largeBitSize = largeByteSize,
                };
            }
            case ZydisRegisterClass::ZYDIS_REGCLASS_X87:
            {
                const std::uint16_t baseOffset = offsetof(detail::ThreadContext, x87) + offsetof(detail::X87State, regs);
                const std::uint16_t regId = ZydisRegisterGetId(reg);
                const std::uint16_t regOffset = baseOffset + (regId * largeByteSize);
                const std::uint16_t regOffsetWithLocal = regOffset;

                assert(regOffset - baseOffset < sizeof(detail::X87State::regs));

                return RegInfo{
                    .offset = regOffsetWithLocal,
                    .bitSize = regSize,
                    .base = regOffset,
                    .largeBitSize = largeBitSize,
                };
            }
            case ZydisRegisterClass::ZYDIS_REGCLASS_SEGMENT:
            {
                const std::uint16_t baseOffset = offsetof(detail::ThreadContext, segSelectors);
                const std::uint16_t regId = ZydisRegisterGetId(reg);
                const std::uint16_t regOffset = baseOffset + (regId * sizeof(std::uint16_t));

                assert(regOffset - baseOffset < sizeof(detail::ThreadContext::segSelectors));

                return RegInfo{
                    .offset = regOffset,
                    .bitSize = 16,
                    .base = regOffset,
                    .largeBitSize = 16,
                };
            }
            case ZydisRegisterClass::ZYDIS_REGCLASS_XMM:
            case ZydisRegisterClass::ZYDIS_REGCLASS_YMM:
            case ZydisRegisterClass::ZYDIS_REGCLASS_ZMM:
            {
                const std::uint16_t baseOffset = offsetof(detail::ThreadContext, zmmRegs);
                const std::uint16_t regId = ZydisRegisterGetId(reg);
                const std::uint16_t regOffset = baseOffset + (regId * largeByteSize);
                const std::uint16_t regOffsetWithLocal = regOffset;

                assert(regOffset - baseOffset < sizeof(detail::ThreadContext::zmmRegs));

                return RegInfo{
                    .offset = regOffsetWithLocal,
                    .bitSize = regSize,
                    .base = regOffset,
                    .largeBitSize = largeBitSize,
                };
            }
        }

        assert(false);
        return {};
    }

} // namespace zyemu