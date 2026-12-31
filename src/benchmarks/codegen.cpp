#include "bench.hpp"

namespace zyemu::benchmarks
{
    static void runCodegen(State& state, std::initializer_list<std::uint8_t> instr)
    {
        Emulator emu(instr, 1);

        while (state.keepRunning())
        {
            emu.ctx.clearCodeCache(false);
            emu.ctx.setRegValue(emu.tid, x86::rip, kCodeBase);
            emu.ctx.setRegValue(emu.tid, x86::rsp, kStackBase);
            if (!emu.step())
            {
                state.skipWithError("step failed");
                break;
            }
        }
    }

    static void BM_Codegen_Nop(State& state)
    {
        runCodegen(state, { 0x90 });
    }
    BENCHMARK(BM_Codegen_Nop);

    static void BM_Codegen_AddRegReg(State& state)
    {
        runCodegen(state, { 0x48, 0x01, 0xD8 });
    }
    BENCHMARK(BM_Codegen_AddRegReg);

    static void BM_Codegen_AddMemReg(State& state)
    {
        runCodegen(state, { 0x48, 0x01, 0x03 });
    }
    BENCHMARK(BM_Codegen_AddMemReg);

    static void BM_Codegen_Jcc(State& state)
    {
        runCodegen(state, { 0x74, 0x00 });
    }
    BENCHMARK(BM_Codegen_Jcc);

    static void BM_Codegen_Push(State& state)
    {
        runCodegen(state, { 0x50 });
    }
    BENCHMARK(BM_Codegen_Push);

    static void BM_Codegen_DivRegReg(State& state)
    {
        runCodegen(state, { 0x48, 0xF7, 0xF3 });
    }
    BENCHMARK(BM_Codegen_DivRegReg);

    static void BM_Codegen_Addps(State& state)
    {
        runCodegen(state, { 0x0F, 0x58, 0xC1 });
    }
    BENCHMARK(BM_Codegen_Addps);

    static void BM_Codegen_Vaddps(State& state)
    {
        runCodegen(state, { 0xC5, 0xF4, 0x58, 0xC2 });
    }
    BENCHMARK(BM_Codegen_Vaddps);

    static void BM_Codegen_Fadd(State& state)
    {
        runCodegen(state, { 0xD8, 0xC1 });
    }
    BENCHMARK(BM_Codegen_Fadd);

    static void BM_Codegen_Movsb(State& state)
    {
        runCodegen(state, { 0xA4 });
    }
    BENCHMARK(BM_Codegen_Movsb);

} // namespace zyemu::benchmarks
