#pragma once

#include <Zydis/Mnemonic.h>
#include <Zydis/SharedTypes.h>
#include <cstddef>
#include <cstdint>
#include <span>
#include <zyemu/registers.hpp>
#include <zyemu/types.hpp>

namespace zyemu
{
    namespace detail
    {
        struct CPUState;
    }

    class Context
    {
        detail::CPUState* state{};

    public:
        Context();
        ~Context();

        StatusCode setMode(ZydisMachineMode mode);

        void setMemReadHandler(MemoryReadHandler callback, void* userData);

        void setMemWriteHandler(MemoryWriteHandler callback, void* userData);

        void clearCodeCache();

        ThreadId createThread();

        void destroyThread(ThreadId tid);

        StatusCode setRegData(ThreadId tid, Reg reg, std::span<const std::byte> data);

        template<typename T> StatusCode setRegValue(ThreadId tid, Reg reg, T value)
        {
            return setRegData(tid, reg, { reinterpret_cast<const std::byte*>(&value), sizeof(T) });
        }

        StatusCode getRegData(ThreadId tid, Reg reg, std::span<std::byte> buffer);

        template<typename T> StatusCode getRegValue(ThreadId tid, Reg reg, T& value)
        {
            return getRegData(tid, reg, { reinterpret_cast<std::byte*>(&value), sizeof(T) });
        }

        StatusCode step(ThreadId tid);

        StatusCode writeMem(std::uint64_t address, std::span<const std::byte> data);
        StatusCode writeMem(std::uint64_t address, std::span<const std::uint8_t> data)
        {
            return writeMem(address, std::span<const std::byte>(reinterpret_cast<const std::byte*>(data.data()), data.size()));
        }
        template<typename T> StatusCode writeMemValue(std::uint64_t address, const T& value)
        {
            return writeMem(address, { reinterpret_cast<const std::byte*>(&value), sizeof(T) });
        }

        StatusCode readMem(std::uint64_t address, std::span<std::byte> buffer);
        StatusCode readMem(std::uint64_t address, std::span<std::uint8_t> buffer)
        {
            return readMem(address, std::span<std::byte>(reinterpret_cast<std::byte*>(buffer.data()), buffer.size()));
        }
        template<typename T> StatusCode readMemValue(std::uint64_t address, T& value)
        {
            return readMem(address, { reinterpret_cast<std::byte*>(&value), sizeof(T) });
        }

        void setInstructionHook(ZydisMnemonic mnemonic, InstructionHook callback, void* userData);
    };

} // namespace zyemu
