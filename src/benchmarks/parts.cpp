#include "bench.hpp"
#include "codecache.hpp"
#include "codegen.hpp"
#include "internal.hpp"
#include "thread.hpp"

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
        const MemoryReadHandler handler = readHandler;
        std::array<std::byte, 16> buffer{};

        while (state.keepRunning())
        {
            doNotOptimize(handler(ThreadId{}, kCodeBase, buffer.data(), 8, nullptr));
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

    static void runHandler(State& state, std::span<const std::uint8_t> bytes)
    {
        detail::CPUState cpuState{};
        cpuState.mode = ZYDIS_MACHINE_MODE_LONG_64;
        ZydisDecoderInit(&cpuState.decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
        ZydisDecoderInit(&cpuState.ldeDecoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
        ZydisDecoderEnableMode(&cpuState.ldeDecoder, ZYDIS_DECODER_MODE_MINIMAL, true);
        cpuState.memReadHandler = readHandler;
        cpuState.memWriteHandler = writeHandler;

        detail::InstructionData instrData{};
        instrData.length = static_cast<std::uint8_t>(bytes.size());
        std::memcpy(instrData.data.data(), bytes.data(), bytes.size());

        auto func = codegen::generate(&cpuState, kCodeBase, instrData);
        if (!func)
        {
            state.skipWithError("generate failed");
            codecache::destroyCodeCache(&cpuState);
            return;
        }

        detail::ThreadContext ctx{};
        ctx.cpuState = &cpuState;
        ctx.rip = kCodeBase;

        const auto rbxInfo = getContextRegInfo(ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_REGISTER_RBX);
        const std::uint64_t dataAddress = kDataBase;
        std::memcpy(reinterpret_cast<std::byte*>(&ctx) + rbxInfo.offset, &dataAddress, sizeof(dataAddress));

        while (state.keepRunning())
        {
            doNotOptimize((*func)(&ctx));
        }

        codecache::destroyCodeCache(&cpuState);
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
