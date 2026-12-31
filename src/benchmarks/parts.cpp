#include "bench.hpp"
#include "codegen.hpp"
#include "internal.hpp"

#include <Zydis/Zydis.h>
#include <map>
#include <random>
#include <vector>

namespace zyemu::benchmarks
{
    static const std::uint8_t kNop[] = { 0x90 };
    static const std::uint8_t kAddRegReg[] = { 0x48, 0x01, 0xD8 };
    static const std::uint8_t kAddMemReg[] = { 0x48, 0x01, 0x03 };
    static const std::uint8_t kAddps[] = { 0x0F, 0x58, 0xC1 };
    static const std::uint8_t kVaddps[] = { 0xC5, 0xF4, 0x58, 0xC2 };
    static const std::uint8_t kFadd[] = { 0xD8, 0xC1 };

    static void BM_Part_FetchInstruction(State& state)
    {
        Context ctx;
        const MemoryReadHandler handler = readHandler;
        std::array<std::byte, 16> buffer{};

        while (state.keepRunning())
        {
            doNotOptimize(handler(ctx, ThreadId{}, kCodeBase, buffer.data(), 8, MemoryAccessType::instruction, nullptr));
            clobberMemory();
        }
    }
    BENCHMARK(BM_Part_FetchInstruction);

    static void runDecode(State& state, std::span<const std::uint8_t> bytes, bool minimal)
    {
        ZydisDecoder decoder{};
        ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
        ZydisDecoderEnableMode(&decoder, ZYDIS_DECODER_MODE_MINIMAL, minimal);

        std::array<std::uint8_t, 16> buffer{};
        std::memcpy(buffer.data(), bytes.data(), bytes.size());

        ZydisDecodedInstruction instr{};
        while (state.keepRunning())
        {
            doNotOptimize(ZydisDecoderDecodeInstruction(&decoder, nullptr, buffer.data(), 8, &instr));
            doNotOptimize(instr);
        }
    }

    static void BM_Part_DecodeMinimal_Nop(State& state)
    {
        runDecode(state, kNop, true);
    }
    BENCHMARK(BM_Part_DecodeMinimal_Nop);

    static void BM_Part_DecodeMinimal_AddRegReg(State& state)
    {
        runDecode(state, kAddRegReg, true);
    }
    BENCHMARK(BM_Part_DecodeMinimal_AddRegReg);

    static void BM_Part_DecodeMinimal_Vaddps(State& state)
    {
        runDecode(state, kVaddps, true);
    }
    BENCHMARK(BM_Part_DecodeMinimal_Vaddps);

    static void BM_Part_DecodeFull_AddRegReg(State& state)
    {
        runDecode(state, kAddRegReg, false);
    }
    BENCHMARK(BM_Part_DecodeFull_AddRegReg);

    static void BM_Part_CacheLookup(State& state)
    {
        const auto entryCount = static_cast<std::size_t>(state.arg());

        std::mt19937_64 rng(1234);
        decltype(detail::CPUState::cacheEntries) cache;
        std::vector<std::uint64_t> keys;
        keys.reserve(entryCount);

        std::uint64_t address = kCodeBase;
        while (cache.size() < entryCount)
        {
            address += 1 + (rng() % 15);
            const auto key = address;
            if (!cache.contains(key))
            {
                cache.insert(key, detail::CacheEntry{});
                keys.push_back(key);
            }
        }

        std::shuffle(keys.begin(), keys.end(), rng);

        std::size_t index{};
        while (state.keepRunning())
        {
            auto* entry = cache.find(keys[index]);
            doNotOptimize(entry);
            if (++index == keys.size())
            {
                index = 0;
            }
        }
    }
    BENCHMARK_ARGS(BM_Part_CacheLookup, 1, 1000, 100000, 1000000);

    class InternalContext : public Context
    {
    public:
        detail::CPUState* getState()
        {
            return state;
        }
    };

    static void runHandler(State& state, std::span<const std::uint8_t> bytes)
    {
        InternalContext ctx;
        ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(readHandler);
        ctx.setMemWriteHandler(writeHandler);

        const auto tid = ctx.createThread();
        ctx.setRegValue(tid, x86::rip, kCodeBase);
        ctx.setRegValue(tid, x86::rbx, kDataBase);

        detail::InstructionData instrData{};
        instrData.length = static_cast<std::uint8_t>(bytes.size());
        std::memcpy(instrData.data.data(), bytes.data(), bytes.size());

        auto func = codegen::generate(ctx.getState(), kCodeBase, instrData);
        if (!func)
        {
            state.skipWithError("generate failed");
            return;
        }

        auto* threadCtx = &ctx.getState()->threads[0].context;

        while (state.keepRunning())
        {
            doNotOptimize((*func)(threadCtx));
        }
    }

    static void BM_Part_Handler_Nop(State& state)
    {
        runHandler(state, kNop);
    }
    BENCHMARK(BM_Part_Handler_Nop);

    static void BM_Part_Handler_AddRegReg(State& state)
    {
        runHandler(state, kAddRegReg);
    }
    BENCHMARK(BM_Part_Handler_AddRegReg);

    static void BM_Part_Handler_AddMemReg(State& state)
    {
        runHandler(state, kAddMemReg);
    }
    BENCHMARK(BM_Part_Handler_AddMemReg);

    static void BM_Part_Handler_Addps(State& state)
    {
        runHandler(state, kAddps);
    }
    BENCHMARK(BM_Part_Handler_Addps);

    static void BM_Part_Handler_Fadd(State& state)
    {
        runHandler(state, kFadd);
    }
    BENCHMARK(BM_Part_Handler_Fadd);

} // namespace zyemu::benchmarks
