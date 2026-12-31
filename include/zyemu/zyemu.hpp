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
    protected:
        detail::CPUState* state{};

    public:
        Context();
        Context(const Context&) = delete;
        ~Context();
        Context& operator=(const Context&) = delete;

        StatusCode setMode(ZydisMachineMode mode);

        StatusCode setCpuModel(CpuModel model);

        // Assigns user data to this context.
        void setUserData(void* userData);

        // Retrieves user data for this context.
        void* getUserData() const;

        // Register a memory read handler for this context, the optional user data will be passed when called, the handler will
        // not pass the context user data. The registered handler will take priority over mapped memory.
        void setMemReadHandler(MemoryReadHandler callback, void* userData = nullptr);

        // Register a memory write handler for this context, the optional user data will be passed when called, the handler will
        // not pass the context user data. The registered handler will take priority over mapped memory.
        void setMemWriteHandler(MemoryWriteHandler callback, void* userData = nullptr);

        // Clears the entire code cache, any subsequent step will generate the code again. If
        // releaseMemory is true it will also deallocate any existing pages.
        void clearCodeCache(bool releaseMemory);

        ThreadId createThread();

        StatusCode destroyThread(ThreadId tid);

        ThreadState getThreadState(ThreadId tid);

        StatusCode setRegData(ThreadId tid, Reg reg, std::span<const std::byte> data);

        template<typename T> StatusCode setRegValue(ThreadId tid, Reg reg, T value)
        {
            return setRegData(tid, reg, std::as_bytes(std::span{ &value, 1 }));
        }

        StatusCode getRegData(ThreadId tid, Reg reg, std::span<std::byte> buffer);

        template<typename T> StatusCode getRegValue(ThreadId tid, Reg reg, T& value)
        {
            return getRegData(tid, reg, std::as_writable_bytes(std::span{ &value, 1 }));
        }

        StatusCode setSegmentBase(ThreadId tid, x86::Seg seg, std::uint64_t base);

        Result<std::uint64_t> getSegmentBase(ThreadId tid, x86::Seg seg);

        StatusCode step(ThreadId tid);

        StatusCode mapMemory(std::uint64_t address, std::size_t size, MemoryProtection protection);

        StatusCode protectMemory(std::uint64_t address, std::size_t size, MemoryProtection protection);

        StatusCode unmapMemory(std::uint64_t address, std::size_t size);

        StatusCode writeMem(std::uint64_t address, std::span<const std::byte> data);
        StatusCode writeMem(std::uint64_t address, std::span<const std::uint8_t> data)
        {
            return writeMem(address, std::as_bytes(data));
        }
        template<typename T> StatusCode writeMemValue(std::uint64_t address, const T& value)
        {
            return writeMem(address, std::as_bytes(std::span{ &value, 1 }));
        }

        StatusCode readMem(std::uint64_t address, std::span<std::byte> buffer);
        StatusCode readMem(std::uint64_t address, std::span<std::uint8_t> buffer)
        {
            return readMem(address, std::as_writable_bytes(buffer));
        }
        template<typename T> StatusCode readMemValue(std::uint64_t address, T& value)
        {
            return readMem(address, std::as_writable_bytes(std::span{ &value, 1 }));
        }

        void setInstructionHook(ZydisMnemonic mnemonic, InstructionHook callback, void* userData);
    };

} // namespace zyemu
