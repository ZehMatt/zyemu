#pragma once

#include "hashmap.hpp"

#include <Zydis/Decoder.h>
#include <array>
#include <atomic>
#include <map>
#include <sfl/map.hpp>
#include <sfl/segmented_vector.hpp>
#include <sfl/small_vector.hpp>
#include <zyemu/platform.hpp>
#include <zyemu/types.hpp>

namespace zyemu
{
    class Context;

    namespace detail
    {
        struct CPUState;

        struct X87State
        {
            using Reg = std::array<std::byte, 10>;

            std::uint16_t control{ 0x037F };
            std::uint16_t reserved0{};
            std::uint16_t status{};
            std::uint16_t reserved1{};
            std::uint16_t tag{ 0xFFFF };
            std::uint16_t reserved2{};
            std::uint32_t instrPointer{};
            std::uint16_t instrSelector{};
            std::uint16_t opcode{};
            std::uint32_t dataPointer{};
            std::uint16_t dataSelector{};
            std::uint16_t reserved3{};
            std::array<Reg, 8> regs{};
        };
        static_assert(sizeof(X87State) == 108);

        struct ThreadContext
        {
            // We use the largest possible size as its backwards compatible with smaller registers.
            using GpReg = std::array<std::byte, 8>;
            using MmxReg = std::array<std::byte, 8>;
            using X87Reg = std::array<std::byte, 10>;
            using TmmReg = std::array<std::byte, 16>;
            using ZmmReg = std::array<std::byte, 64>;
            using KReg = std::array<std::byte, 64>;

            // Not really part of the context but can be useful for callbacks.
            CPUState* cpuState{};
            ThreadId tid{ ThreadId::invalid };
            StatusCode status{ StatusCode::success };

            std::uint64_t rip{};
            std::uint64_t flags{};
            std::array<GpReg, 16> gpRegs{};
            X87State x87{};
            std::uint64_t x87InstrPointer64{};
            std::uint64_t x87DataPointer64{};
            std::uint32_t mxcsr{ 0x1F80 };
            std::array<std::uint16_t, 6> segSelectors{};
            std::uint64_t fsBase{};
            std::uint64_t gsBase{};
            std::array<ZmmReg, 32> zmmRegs{};
            std::array<TmmReg, 8> tmmRegs{};
            std::array<KReg, 8> kRegs{};
        };

        struct ThreadData
        {
            Context* owner{};
            ThreadState state{};
            ThreadContext context{};
            std::uint8_t version{};
        };

        struct CacheRegion
        {
            std::uint64_t base{};
            std::size_t size{};
            std::size_t capacity{};
            std::byte* data{};
        };

        using CodeCacheFunc = StatusCode(ZYEMU_FASTCALL*)(ThreadContext* th);

        // First byte is the length of the instruction followed by the instruction data.
        using InstructionBytes = std::array<std::byte, 15>;

        struct InstructionData
        {
            union
            {
                struct
                {
                    std::uint8_t length;
                    InstructionBytes data;
                };

                struct
                {
                    std::uint64_t low;
                    std::uint64_t high;
                };
            };

            constexpr bool operator==(const InstructionData& other) const
            {
                return low == other.low && high == other.high;
            }

            constexpr bool operator<(const InstructionData& other) const
            {
                return std::tie(low, high) < std::tie(other.low, other.high);
            }

            constexpr std::span<std::byte> buffer()
            {
                return { data.data(), length };
            }

            constexpr std::span<const std::byte> buffer() const
            {
                return { data.data(), length };
            }
        };

        enum class FlagFormula : std::uint8_t
        {
            native,
            keep,
            zero,
            one,
            resultZF,
            resultSF,
            resultPF,
            bitScanPF,
            asIfOne,
            lastStep,
        };

        inline constexpr std::size_t kFixupFlagCount = 6;

        struct FixupOperand
        {
            ZydisRegister reg{};
            ZydisRegister base{};
            ZydisRegister index{};
            std::uint8_t scale{};
            bool isMemory{};
            std::int64_t disp{};
        };

        enum class DoubleShift16 : std::uint8_t
        {
            none,
            intel,
            amd,
        };

        struct FlagFixup
        {
            ZydisMnemonic mnemonic{};
            std::uint8_t size{};
            std::uint8_t addressWidth{};
            bool hasCount{};
            bool countIsCl{};
            DoubleShift16 doubleShift16{};
            std::uint8_t countImm{};
            FixupOperand value{};
            FixupOperand source{};
            std::array<FlagFormula, kFixupFlagCount> formulas{};
        };

        struct CacheEntry
        {
            std::uint64_t address{};
            std::uint64_t cacheAddress{};
            std::uint32_t size{};
            ZydisMnemonic mnemonic{};
            CodeCacheFunc func{};
            InstructionData instrData{};
        };

        struct InstructionHookEntry
        {
            InstructionHook callback{};
            void* userData{};
        };

        inline constexpr std::size_t kPageShift = 12;
        inline constexpr std::size_t kPageSize = std::size_t{ 1 } << kPageShift;
        inline constexpr std::size_t kPageTableBits = 9;
        inline constexpr std::size_t kPageTableEntries = std::size_t{ 1 } << kPageTableBits;
        inline constexpr std::size_t kPageTableLevels = 4;

        struct MemoryPage
        {
            std::atomic<std::uint32_t> refCount{ 1 };
            alignas(64) std::array<std::byte, kPageSize> data{};
        };

        inline constexpr std::uintptr_t kPageEntryProtectionMask = 0x7;
        static_assert(alignof(MemoryPage) > kPageEntryProtectionMask);

        struct MemoryNode
        {
            std::atomic<std::uint32_t> refCount{ 1 };
            std::array<void*, kPageTableEntries> entries{};
        };

        struct AddressSpace
        {
            void* root{};
        };

        struct CPUState
        {
            Context* owner{};

            ZydisMachineMode mode{};
            CpuModel cpuModel{ CpuModel::host };
            ZydisDecoder decoder{};
            ZydisDecoder ldeDecoder{};

            sfl::segmented_vector<ThreadData, 16> threads{};
            std::array<InstructionHookEntry, ZYDIS_MNEMONIC_MAX_VALUE + 1> instrHooks{};

            void* userData{};

            MemoryReadHandler memReadHandler{};
            void* memReadUserData{};

            MemoryWriteHandler memWriteHandler{};
            void* memWriteUserData{};

            AddressSpace memory{};

            sfl::small_vector<CacheRegion, 64> cacheRegions{};
            HashMap<std::uint64_t, CacheEntry> cacheEntries{};
        };

    } // namespace detail

} // namespace zyemu