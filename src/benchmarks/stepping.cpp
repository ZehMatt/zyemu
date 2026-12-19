#include "bench.hpp"

namespace zyemu::benchmarks
{
    static void BM_Step_Nop(State& state)
    {
        runCachedSteps(state, { 0x90 });
    }
    BENCHMARK(BM_Step_Nop);

    static void BM_Step_AddRegReg(State& state)
    {
        runCachedSteps(state, { 0x48, 0x01, 0xD8 });
    }
    BENCHMARK(BM_Step_AddRegReg);

    static void BM_Step_ImulRegReg(State& state)
    {
        runCachedSteps(state, { 0x48, 0x0F, 0xAF, 0xC3 });
    }
    BENCHMARK(BM_Step_ImulRegReg);

    static void BM_Step_AdcRegReg(State& state)
    {
        runCachedSteps(state, { 0x48, 0x11, 0xD8 });
    }
    BENCHMARK(BM_Step_AdcRegReg);

    static void BM_Step_Lea(State& state)
    {
        runCachedSteps(state, { 0x48, 0x8D, 0x44, 0x1B, 0x10 });
    }
    BENCHMARK(BM_Step_Lea);

    static void BM_Step_Jcc(State& state)
    {
        runCachedSteps(state, { 0x74, 0x00 });
    }
    BENCHMARK(BM_Step_Jcc);

    static void BM_Step_DivRegReg(State& state)
    {
        runCachedSteps(state, { 0x48, 0xF7, 0xF3 });
    }
    BENCHMARK(BM_Step_DivRegReg);

    static void BM_Step_Paddd(State& state)
    {
        runCachedSteps(state, { 0x66, 0x0F, 0xFE, 0xC1 });
    }
    BENCHMARK(BM_Step_Paddd);

    static void BM_Step_Addps(State& state)
    {
        runCachedSteps(state, { 0x0F, 0x58, 0xC1 });
    }
    BENCHMARK(BM_Step_Addps);

    static void BM_Step_Vaddps(State& state)
    {
        runCachedSteps(state, { 0xC5, 0xF4, 0x58, 0xC2 });
    }
    BENCHMARK(BM_Step_Vaddps);

    static void BM_Step_Fadd(State& state)
    {
        runCachedSteps(state, { 0xD8, 0xC1 });
    }
    BENCHMARK(BM_Step_Fadd);

    static void BM_Step_Paddb_Mmx(State& state)
    {
        runCachedSteps(state, { 0x0F, 0xFC, 0xC1 });
    }
    BENCHMARK(BM_Step_Paddb_Mmx);

} // namespace zyemu::benchmarks
