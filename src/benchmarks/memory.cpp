#include "bench.hpp"

namespace zyemu::benchmarks
{
    static void BM_Memory_MovRegReg(State& state)
    {
        runCachedSteps(state, { 0x48, 0x89, 0xD8 });
    }
    BENCHMARK(BM_Memory_MovRegReg);

    static void BM_Memory_Read64(State& state)
    {
        runCachedSteps(state, { 0x48, 0x8B, 0x03 });
    }
    BENCHMARK(BM_Memory_Read64);

    static void BM_Memory_Write64(State& state)
    {
        runCachedSteps(state, { 0x48, 0x89, 0x03 });
    }
    BENCHMARK(BM_Memory_Write64);

    static void BM_Memory_ReadModifyWrite64(State& state)
    {
        runCachedSteps(state, { 0x48, 0x01, 0x03 });
    }
    BENCHMARK(BM_Memory_ReadModifyWrite64);

    static void BM_Memory_Read128(State& state)
    {
        runCachedSteps(state, { 0x0F, 0x10, 0x03 });
    }
    BENCHMARK(BM_Memory_Read128);

    static void BM_Memory_Write128(State& state)
    {
        runCachedSteps(state, { 0x0F, 0x11, 0x03 });
    }
    BENCHMARK(BM_Memory_Write128);

    static void BM_Memory_Push(State& state)
    {
        runCachedSteps(state, { 0x50 });
    }
    BENCHMARK(BM_Memory_Push);

    static void BM_Memory_Movsb(State& state)
    {
        runCachedSteps(state, { 0xA4 });
    }
    BENCHMARK(BM_Memory_Movsb);

    static void BM_Memory_ApiRead64(State& state)
    {
        Emulator emu({ 0x90 }, 1);
        std::uint64_t value{};

        while (state.keepRunning())
        {
            emu.ctx.readMemValue(kDataBase, value);
            doNotOptimize(value);
        }
    }
    BENCHMARK(BM_Memory_ApiRead64);

    static void BM_Memory_ApiWrite64(State& state)
    {
        Emulator emu({ 0x90 }, 1);
        std::uint64_t value{ 0x1122334455667788 };

        while (state.keepRunning())
        {
            emu.ctx.writeMemValue(kDataBase, value);
            clobberMemory();
        }
    }
    BENCHMARK(BM_Memory_ApiWrite64);

} // namespace zyemu::benchmarks
