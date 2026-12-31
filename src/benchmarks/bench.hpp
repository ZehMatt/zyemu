#pragma once

#include "benchmark.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <zyemu/zyemu.hpp>

namespace zyemu::benchmarks
{
    inline constexpr std::uint64_t kMemoryBase = 0x0000000010000000;
    inline constexpr std::size_t kMemorySize = 0x100000;
    inline constexpr std::uint64_t kCodeBase = kMemoryBase;
    inline constexpr std::uint64_t kDataBase = kMemoryBase + 0x80000;
    inline constexpr std::uint64_t kStackBase = kMemoryBase + 0xF0000;
    inline constexpr std::size_t kCodeCopies = 1024;

    inline std::array<std::byte, kMemorySize>& memory()
    {
        alignas(64) static std::array<std::byte, kMemorySize> buffer{};
        return buffer;
    }

    inline StatusCode ZYEMU_FASTCALL
        readHandler(Context&, ThreadId, std::uint64_t address, void* dst, std::size_t size, MemoryAccessType, void*)
    {
        if (address < kMemoryBase || address + size > kMemoryBase + kMemorySize)
            return StatusCode::invalidMemory;

        std::memcpy(dst, memory().data() + (address - kMemoryBase), size);
        return StatusCode::success;
    }

    inline StatusCode ZYEMU_FASTCALL
        writeHandler(Context&, ThreadId, std::uint64_t address, const void* src, std::size_t size, MemoryAccessType, void*)
    {
        if (address < kMemoryBase || address + size > kMemoryBase + kMemorySize)
            return StatusCode::invalidMemory;

        std::memcpy(memory().data() + (address - kMemoryBase), src, size);
        return StatusCode::success;
    }

    struct Emulator
    {
        Context ctx{};
        ThreadId tid{};
        std::size_t instrLength{};
        std::size_t copies{};
        std::size_t index{};

        explicit Emulator(std::initializer_list<std::uint8_t> instr, std::size_t copyCount = kCodeCopies)
        {
            ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
            ctx.setMemReadHandler(readHandler, nullptr);
            ctx.setMemWriteHandler(writeHandler, nullptr);
            tid = ctx.createThread();

            instrLength = instr.size();
            copies = copyCount;

            auto* code = memory().data() + (kCodeBase - kMemoryBase);
            for (std::size_t i = 0; i < copies; ++i)
            {
                std::memcpy(code + i * instrLength, instr.begin(), instrLength);
            }

            ctx.setRegValue(tid, x86::rip, kCodeBase);
            ctx.setRegValue(tid, x86::rsp, kStackBase);
            ctx.setRegValue(tid, x86::rbx, kDataBase);
            ctx.setRegValue(tid, x86::rsi, kDataBase);
            ctx.setRegValue(tid, x86::rdi, kDataBase + 0x1000);
        }

        void resetIfNeeded()
        {
            if (++index == copies)
            {
                index = 0;
                ctx.setRegValue(tid, x86::rip, kCodeBase);
                ctx.setRegValue(tid, x86::rsp, kStackBase);
                ctx.setRegValue(tid, x86::rsi, kDataBase);
                ctx.setRegValue(tid, x86::rdi, kDataBase + 0x1000);
            }
        }

        bool step()
        {
            return ctx.step(tid) == StatusCode::success;
        }
    };

    inline void runCachedSteps(State& state, std::initializer_list<std::uint8_t> instr)
    {
        Emulator emu(instr);

        while (state.keepRunning())
        {
            if (!emu.step())
            {
                state.skipWithError("step failed");
                break;
            }
            emu.resetIfNeeded();
        }
    }

} // namespace zyemu::benchmarks
