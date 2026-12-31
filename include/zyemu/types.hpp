#pragma once

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <ostream>
#include <variant>
#include <zyemu/platform.hpp>

namespace zyemu
{
    enum class StatusCode : std::uint32_t
    {
        success,
        invalidOperation,
        invalidArgument,
        invalidState,
        invalidInstruction,
        invalidRegister,
        invalidMemory,
        invalidThread,
        invalidCallback,
        invalidMode,
        invalidAddress,
        invalidSize,
        invalidAccess,
        invalidAlignment,
        invalidLength,
        invalidBuffer,
        invalidUserData,
        invalidInstructionPointer,
        invalidStackPointer,
        invalidFramePointer,
        invalidBasePointer,
        invalidSegment,
        invalidFlags,
        invalidRounding,
        invalidMasking,
        invalidBroadcast,
        missingMemoryHandler,
        labelAlreadyBound,
        bufferTooSmall,
        outOfMemory,
        // Code generation errors.
        noFreeRegisters,
        // Execution errors.
        exceptionIntDivideError,
        exceptionIntOverflow,
        exceptionFloatingPointError,
        exceptionSimdFloatingPointError,
        exceptionGeneralProtection,
        exceptionPageFault,
        exceptionInvalidOpcode,
        exceptionSingleStep,
        exceptionBreakpoint,
        systemCall,
        fastFail,
        assertionFailure,
        debugService,
    };

    inline std::ostream& operator<<(std::ostream& os, const StatusCode& status)
    {
        switch (status)
        {
            case StatusCode::success:
                os << "StatusCode::success";
                break;
            case StatusCode::invalidOperation:
                os << "StatusCode::invalidOperation";
                break;
            case StatusCode::invalidArgument:
                os << "StatusCode::invalidArgument";
                break;
            case StatusCode::invalidState:
                os << "StatusCode::invalidState";
                break;
            case StatusCode::invalidInstruction:
                os << "StatusCode::invalidInstruction";
                break;
            case StatusCode::invalidRegister:
                os << "StatusCode::invalidRegister";
                break;
            case StatusCode::invalidMemory:
                os << "StatusCode::invalidMemory";
                break;
            case StatusCode::invalidThread:
                os << "StatusCode::invalidThread";
                break;
            case StatusCode::invalidCallback:
                os << "StatusCode::invalidCallback";
                break;
            case StatusCode::invalidMode:
                os << "StatusCode::invalidMode";
                break;
            case StatusCode::invalidAddress:
                os << "StatusCode::invalidAddress";
                break;
            case StatusCode::invalidSize:
                os << "StatusCode::invalidSize";
                break;
            case StatusCode::invalidAccess:
                os << "StatusCode::invalidAccess";
                break;
            case StatusCode::invalidAlignment:
                os << "StatusCode::invalidAlignment";
                break;
            case StatusCode::invalidLength:
                os << "StatusCode::invalidLength";
                break;
            case StatusCode::invalidBuffer:
                os << "StatusCode::invalidBuffer";
                break;
            case StatusCode::invalidUserData:
                os << "StatusCode::invalidUserData";
                break;
            case StatusCode::invalidInstructionPointer:
                os << "StatusCode::invalidInstructionPointer";
                break;
            case StatusCode::invalidStackPointer:
                os << "StatusCode::invalidStackPointer";
                break;
            case StatusCode::invalidFramePointer:
                os << "StatusCode::invalidFramePointer";
                break;
            case StatusCode::invalidBasePointer:
                os << "StatusCode::invalidBasePointer";
                break;
            case StatusCode::invalidSegment:
                os << "StatusCode::invalidSegment";
                break;
            case StatusCode::invalidFlags:
                os << "StatusCode::invalidFlags";
                break;
            case StatusCode::invalidRounding:
                os << "StatusCode::invalidRounding";
                break;
            case StatusCode::invalidMasking:
                os << "StatusCode::invalidMasking";
                break;
            case StatusCode::invalidBroadcast:
                os << "StatusCode::invalidBroadcast";
                break;
            case StatusCode::labelAlreadyBound:
                os << "StatusCode::labelAlreadyBound";
                break;
            case StatusCode::bufferTooSmall:
                os << "StatusCode::bufferTooSmall";
                break;
            case StatusCode::outOfMemory:
                os << "StatusCode::outOfMemory";
                break;
            case StatusCode::exceptionIntDivideError:
                os << "StatusCode::exceptionIntDivideError";
                break;
            case StatusCode::exceptionIntOverflow:
                os << "StatusCode::exceptionIntOverflow";
                break;
            case StatusCode::exceptionFloatingPointError:
                os << "StatusCode::exceptionFloatingPointError";
                break;
            case StatusCode::exceptionSimdFloatingPointError:
                os << "StatusCode::exceptionSimdFloatingPointError";
                break;
            case StatusCode::exceptionGeneralProtection:
                os << "StatusCode::exceptionGeneralProtection";
                break;
            case StatusCode::exceptionPageFault:
                os << "StatusCode::exceptionPageFault";
                break;
            case StatusCode::exceptionInvalidOpcode:
                os << "StatusCode::exceptionInvalidOpcode";
                break;
            case StatusCode::exceptionSingleStep:
                os << "StatusCode::exceptionSingleStep";
                break;
            case StatusCode::exceptionBreakpoint:
                os << "StatusCode::exceptionBreakpoint";
                break;
            case StatusCode::systemCall:
                os << "StatusCode::systemCall";
                break;
            case StatusCode::fastFail:
                os << "StatusCode::fastFail";
                break;
            case StatusCode::assertionFailure:
                os << "StatusCode::assertionFailure";
                break;
            case StatusCode::debugService:
                os << "StatusCode::debugService";
                break;
            default:
                assert(false);
                break;
        }
        return os;
    }

    template<typename TResult> struct Result
    {
        using TResultReal = std::conditional_t<std::is_void_v<TResult>, std::monostate, TResult>;

        std::variant<TResultReal, StatusCode> value{};

        constexpr Result() = default;

        constexpr Result(const TResult& value)
            : value(value)
        {
        }

        constexpr Result(TResult&& value)
            : value(std::move(value))
        {
        }

        constexpr Result(StatusCode error)
            : value{ error }
        {
        }

        constexpr bool hasValue() const
        {
            return !hasError();
        }

        constexpr bool hasError() const
        {
            return std::holds_alternative<StatusCode>(value);
        }

        constexpr TResult& getValue()
        {
            assert(hasValue());
            return std::get<TResult>(value);
        }

        constexpr const TResult& getValue() const
        {
            return std::get<TResult>(value);
        }

        constexpr StatusCode& getError()
        {
            return std::get<StatusCode>(value);
        }

        constexpr const StatusCode& getError() const
        {
            return std::get<StatusCode>(value);
        }

        constexpr operator bool() const
        {
            return hasValue();
        }

        constexpr TResult& operator*()
        {
            return getValue();
        }

        constexpr const TResult& operator*() const
        {
            return getValue();
        }

        constexpr TResult* operator->()
        {
            return &getValue();
        }

        constexpr const TResult* operator->() const
        {
            return &getValue();
        }
    };

    enum class ThreadId : std::uint32_t
    {
        invalid = 0xFFFFFFFFU,
    };

    enum class ThreadState : std::uint32_t
    {
        dead,
        idle,
        running,
        invalid = 0xFFFFFFFFU,
    };

    enum class CpuModel : std::uint8_t
    {
        host,
        intelNehalem,
        intelHaswell,
        intelGracemont,
        intelPantherLake,
        amdZen1,
        amdZen4,
    };

    enum class MemoryProtection : std::uint8_t
    {
        none = 0,
        read = 1U << 0,
        write = 1U << 1,
        execute = 1U << 2,
    };

    constexpr MemoryProtection operator|(MemoryProtection a, MemoryProtection b)
    {
        return static_cast<MemoryProtection>(static_cast<std::uint8_t>(a) | static_cast<std::uint8_t>(b));
    }

    constexpr MemoryProtection operator&(MemoryProtection a, MemoryProtection b)
    {
        return static_cast<MemoryProtection>(static_cast<std::uint8_t>(a) & static_cast<std::uint8_t>(b));
    }

    // Memory access type specifies what the read/write handlers are about to access.
    // MemoryAccessType::direct means that the handler was invoked from the API such as memRead or memWrite.
    enum class MemoryAccessType : std::uint8_t
    {
        data,
        instruction,
        direct,
    };

    using MemoryReadHandler = StatusCode(ZYEMU_FASTCALL*)(
        class Context& ctx, ThreadId tid, uint64_t address, void* buffer, size_t length, MemoryAccessType accessType,
        void* userData);

    using MemoryWriteHandler = StatusCode(ZYEMU_FASTCALL*)(
        class Context& ctx, ThreadId tid, uint64_t address, const void* buffer, size_t length, MemoryAccessType accessType,
        void* userData);

    using InstructionHook = StatusCode(ZYEMU_FASTCALL*)(class Context& ctx, ThreadId tid, uint64_t ip, void* userData);

} // namespace zyemu