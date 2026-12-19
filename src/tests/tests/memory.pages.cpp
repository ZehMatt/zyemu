#include "cpu.memory.hpp"
#include "internal.hpp"
#include "testing.hpp"

#include <array>
#include <cstring>
#include <set>
#include <zyemu/zyemu.hpp>

namespace zyemu::tests
{
    namespace
    {
        constexpr std::uint64_t kBase = 0x10000000;
        constexpr std::size_t kPage = detail::kPageSize;

        constexpr auto kR = MemoryProtection::read;
        constexpr auto kW = MemoryProtection::write;
        constexpr auto kX = MemoryProtection::execute;
        constexpr auto kRW = kR | kW;
        constexpr auto kRX = kR | kX;
        constexpr auto kRWX = kR | kW | kX;

        struct Space
        {
            detail::CPUState state{};

            ~Space()
            {
                zyemu::memory::destroy(&state);
            }

            StatusCode map(std::uint64_t address, std::size_t size, MemoryProtection protection = kRWX)
            {
                return zyemu::memory::map(&state, address, size, protection);
            }

            StatusCode protect(std::uint64_t address, std::size_t size, MemoryProtection protection)
            {
                return zyemu::memory::protect(&state, address, size, protection);
            }

            StatusCode unmap(std::uint64_t address, std::size_t size)
            {
                return zyemu::memory::unmap(&state, address, size);
            }

            StatusCode read(std::uint64_t address, void* buffer, std::size_t length, MemoryProtection required = kR)
            {
                return zyemu::memory::readMemory(&state, ThreadId::invalid, address, buffer, length, required);
            }

            StatusCode write(std::uint64_t address, const void* buffer, std::size_t length, MemoryProtection required = kW)
            {
                return zyemu::memory::writeMemory(&state, ThreadId::invalid, address, buffer, length, required);
            }

            template<typename T> StatusCode writeValue(std::uint64_t address, const T& value)
            {
                return write(address, &value, sizeof(T));
            }

            template<typename T> T readValue(std::uint64_t address)
            {
                T value{};
                read(address, &value, sizeof(T));
                return value;
            }
        };

        struct TableStats
        {
            std::size_t nodes{};
            std::size_t distinctPages{};
        };

        void collectStats(const void* entry, std::size_t level, std::set<const void*>& pages, std::size_t& nodes)
        {
            if (entry == nullptr)
            {
                return;
            }

            ++nodes;
            for (const auto* child : static_cast<const detail::MemoryNode*>(entry)->entries)
            {
                if (child == nullptr)
                {
                    continue;
                }

                if (level == 0)
                {
                    pages.insert(
                        reinterpret_cast<const void*>(
                            reinterpret_cast<std::uintptr_t>(child) & ~detail::kPageEntryProtectionMask));
                }
                else
                {
                    collectStats(child, level - 1, pages, nodes);
                }
            }
        }

        TableStats getStats(const detail::CPUState& state)
        {
            std::set<const void*> pages;
            TableStats stats{};
            collectStats(state.memory.root, detail::kPageTableLevels - 1, pages, stats.nodes);
            stats.distinctPages = pages.size();
            return stats;
        }

        void shareRoot(Space& from, Space& to)
        {
            to.state.memory.root = from.state.memory.root;
            static_cast<detail::MemoryNode*>(from.state.memory.root)->refCount.fetch_add(1);
        }
    } // namespace

    TEST(MemoryPagesTests, unwrittenPagesReadZero)
    {
        Space space;
        ASSERT_EQ(space.map(kBase, 16 * kPage), StatusCode::success);

        std::array<std::uint8_t, 32> buffer;
        buffer.fill(0xAA);
        ASSERT_EQ(space.read(kBase + 5 * kPage + 100, buffer.data(), buffer.size()), StatusCode::success);

        for (auto value : buffer)
        {
            ASSERT_EQ(value, 0);
        }

        ASSERT_EQ(getStats(space.state).distinctPages, 1u);
    }

    TEST(MemoryPagesTests, writeAllocatesOnlyTouchedPage)
    {
        Space space;
        ASSERT_EQ(space.map(kBase, 256 * kPage), StatusCode::success);

        ASSERT_EQ(space.writeValue<std::uint64_t>(kBase + 5 * kPage + 8, 0x1122334455667788), StatusCode::success);

        ASSERT_EQ(getStats(space.state).distinctPages, 2u);
        ASSERT_EQ(space.readValue<std::uint64_t>(kBase + 5 * kPage + 8), 0x1122334455667788u);
        ASSERT_EQ(space.readValue<std::uint64_t>(kBase + 5 * kPage), 0u);
        ASSERT_EQ(space.readValue<std::uint64_t>(kBase + 6 * kPage + 8), 0u);

        ASSERT_EQ(space.writeValue<std::uint32_t>(kBase + 5 * kPage + 64, 0xDEADBEEF), StatusCode::success);
        ASSERT_EQ(getStats(space.state).distinctPages, 2u);
    }

    TEST(MemoryPagesTests, unmappedAccessFaults)
    {
        Space space;

        std::uint64_t value{};
        ASSERT_EQ(space.read(kBase, &value, sizeof(value)), StatusCode::exceptionPageFault);
        ASSERT_EQ(space.write(kBase, &value, sizeof(value)), StatusCode::exceptionPageFault);

        ASSERT_EQ(space.map(kBase, kPage), StatusCode::success);
        ASSERT_EQ(space.read(kBase + kPage, &value, sizeof(value)), StatusCode::exceptionPageFault);
        ASSERT_EQ(space.write(kBase - 8, &value, sizeof(value)), StatusCode::exceptionPageFault);
    }

    TEST(MemoryPagesTests, nonCanonicalAccessFaults)
    {
        Space space;

        std::uint64_t value{};
        ASSERT_EQ(space.read(0x0000800000000000, &value, sizeof(value)), StatusCode::exceptionGeneralProtection);
        ASSERT_EQ(space.write(0x8000000000000000, &value, sizeof(value)), StatusCode::exceptionGeneralProtection);
    }

    TEST(MemoryPagesTests, crossPageAccess)
    {
        Space space;
        ASSERT_EQ(space.map(kBase, 2 * kPage), StatusCode::success);

        const auto address = kBase + kPage - 4;
        ASSERT_EQ(space.writeValue<std::uint64_t>(address, 0x0102030405060708), StatusCode::success);

        ASSERT_EQ(getStats(space.state).distinctPages, 2u);
        ASSERT_EQ(space.readValue<std::uint64_t>(address), 0x0102030405060708u);
        ASSERT_EQ(space.readValue<std::uint32_t>(kBase + kPage), 0x01020304u);
    }

    TEST(MemoryPagesTests, crossIntoUnmappedWritesNothing)
    {
        Space space;
        ASSERT_EQ(space.map(kBase, kPage), StatusCode::success);

        const std::uint64_t value{ 0xFFFFFFFFFFFFFFFF };
        ASSERT_EQ(space.writeValue(kBase + kPage - 4, value), StatusCode::exceptionPageFault);

        ASSERT_EQ(space.readValue<std::uint32_t>(kBase + kPage - 4), 0u);
        ASSERT_EQ(getStats(space.state).distinctPages, 1u);
    }

    TEST(MemoryPagesTests, mapValidation)
    {
        Space space;
        ASSERT_EQ(space.map(kBase + 1, kPage), StatusCode::invalidAlignment);
        ASSERT_EQ(space.map(kBase, kPage + 1), StatusCode::invalidAlignment);
        ASSERT_EQ(space.map(kBase, 0), StatusCode::invalidSize);
        ASSERT_EQ(space.map(0xFFFFFFFFFFFFF000, 2 * kPage), StatusCode::invalidSize);
        ASSERT_EQ(space.map(0x0000800000000000, kPage), StatusCode::invalidAddress);
        ASSERT_EQ(space.map(0x00007FFFFFFFF000, 2 * kPage), StatusCode::invalidAddress);
        ASSERT_EQ(space.state.memory.root, nullptr);
    }

    TEST(MemoryPagesTests, highHalfAddresses)
    {
        Space space;
        constexpr std::uint64_t kHigh = 0xFFFF800000000000;
        ASSERT_EQ(space.map(kHigh, kPage), StatusCode::success);
        ASSERT_EQ(space.map(0xFFFFFFFFFFFFF000, kPage), StatusCode::success);

        ASSERT_EQ(space.writeValue<std::uint64_t>(kHigh, 0xAABBCCDD), StatusCode::success);
        ASSERT_EQ(space.writeValue<std::uint64_t>(0xFFFFFFFFFFFFFFF8, 0x55667788), StatusCode::success);

        ASSERT_EQ(space.readValue<std::uint64_t>(kHigh), 0xAABBCCDDu);
        ASSERT_EQ(space.readValue<std::uint64_t>(0xFFFFFFFFFFFFFFF8), 0x55667788u);

        std::uint64_t value{};
        ASSERT_EQ(space.read(0x00007FFFFFFFF000, &value, sizeof(value)), StatusCode::exceptionPageFault);
    }

    TEST(MemoryPagesTests, remapKeepsContents)
    {
        Space space;
        ASSERT_EQ(space.map(kBase, kPage), StatusCode::success);
        ASSERT_EQ(space.writeValue<std::uint32_t>(kBase, 0x12345678), StatusCode::success);
        ASSERT_EQ(space.map(kBase, 2 * kPage), StatusCode::success);
        ASSERT_EQ(space.readValue<std::uint32_t>(kBase), 0x12345678u);
    }

    TEST(MemoryPagesTests, unmapReleasesEverything)
    {
        Space space;
        ASSERT_EQ(space.map(kBase, 1024 * kPage), StatusCode::success);
        for (std::size_t i = 0; i < 1024; i += 7)
        {
            ASSERT_EQ(space.writeValue<std::uint64_t>(kBase + i * kPage, i), StatusCode::success);
        }

        ASSERT_EQ(space.unmap(kBase, 1024 * kPage), StatusCode::success);
        ASSERT_EQ(space.state.memory.root, nullptr);

        std::uint64_t value{};
        ASSERT_EQ(space.read(kBase, &value, sizeof(value)), StatusCode::exceptionPageFault);
    }

    TEST(MemoryPagesTests, unmapNeverMappedRange)
    {
        Space space;
        ASSERT_EQ(space.unmap(kBase, 64 * kPage), StatusCode::success);
        ASSERT_EQ(space.state.memory.root, nullptr);

        ASSERT_EQ(space.map(kBase, kPage), StatusCode::success);
        ASSERT_EQ(space.unmap(0x7F0000000000, 64 * kPage), StatusCode::success);
        ASSERT_EQ(space.readValue<std::uint64_t>(kBase), 0u);
        ASSERT_EQ(getStats(space.state).nodes, 4u);
    }

    TEST(MemoryPagesTests, unmapPartialRange)
    {
        Space space;
        ASSERT_EQ(space.map(kBase, 4 * kPage), StatusCode::success);
        for (std::size_t i = 0; i < 4; ++i)
        {
            ASSERT_EQ(space.writeValue<std::uint64_t>(kBase + i * kPage, i + 1), StatusCode::success);
        }

        ASSERT_EQ(space.unmap(kBase + kPage, 2 * kPage), StatusCode::success);

        std::uint64_t value{};
        ASSERT_EQ(space.read(kBase + kPage, &value, sizeof(value)), StatusCode::exceptionPageFault);
        ASSERT_EQ(space.read(kBase + 2 * kPage, &value, sizeof(value)), StatusCode::exceptionPageFault);
        ASSERT_EQ(space.readValue<std::uint64_t>(kBase), 1u);
        ASSERT_EQ(space.readValue<std::uint64_t>(kBase + 3 * kPage), 4u);
        ASSERT_EQ(getStats(space.state).distinctPages, 2u);
    }

    TEST(MemoryPagesTests, unmapFreesEmptyNodes)
    {
        Space space;
        constexpr std::uint64_t kFar = 0x7F0000000000;
        ASSERT_EQ(space.map(kBase, kPage), StatusCode::success);
        ASSERT_EQ(space.map(kFar, kPage), StatusCode::success);
        ASSERT_EQ(getStats(space.state).nodes, 7u);

        ASSERT_EQ(space.unmap(kFar, kPage), StatusCode::success);
        ASSERT_EQ(getStats(space.state).nodes, 4u);
        ASSERT_EQ(space.readValue<std::uint64_t>(kBase), 0u);
    }

    TEST(MemoryPagesTests, sharedWriteCopiesPage)
    {
        Space original;
        ASSERT_EQ(original.map(kBase, 4 * kPage), StatusCode::success);
        ASSERT_EQ(original.writeValue<std::uint64_t>(kBase, 0x1111), StatusCode::success);

        Space shared;
        shareRoot(original, shared);

        ASSERT_EQ(shared.writeValue<std::uint64_t>(kBase, 0x2222), StatusCode::success);
        ASSERT_EQ(shared.writeValue<std::uint64_t>(kBase + kPage, 0x3333), StatusCode::success);

        ASSERT_EQ(original.readValue<std::uint64_t>(kBase), 0x1111u);
        ASSERT_EQ(original.readValue<std::uint64_t>(kBase + kPage), 0u);
        ASSERT_EQ(shared.readValue<std::uint64_t>(kBase), 0x2222u);
        ASSERT_EQ(shared.readValue<std::uint64_t>(kBase + kPage), 0x3333u);

        ASSERT_EQ(original.writeValue<std::uint64_t>(kBase, 0x4444), StatusCode::success);
        ASSERT_EQ(shared.readValue<std::uint64_t>(kBase), 0x2222u);
    }

    TEST(MemoryPagesTests, sharedUnmapKeepsOther)
    {
        Space original;
        ASSERT_EQ(original.map(kBase, 4 * kPage), StatusCode::success);
        ASSERT_EQ(original.writeValue<std::uint64_t>(kBase + kPage, 0x5555), StatusCode::success);

        Space shared;
        shareRoot(original, shared);

        ASSERT_EQ(shared.unmap(kBase, 4 * kPage), StatusCode::success);
        ASSERT_EQ(shared.state.memory.root, nullptr);

        ASSERT_EQ(original.readValue<std::uint64_t>(kBase + kPage), 0x5555u);
        ASSERT_EQ(getStats(original.state).distinctPages, 2u);
    }

    TEST(MemoryPagesTests, contextExecutesFromMappedMemory)
    {
        constexpr std::uint64_t kCode = 0x400000;
        constexpr std::uint64_t kStack = 0x7000000;
        constexpr std::uint8_t kShellCode[] = {
            0x48, 0x89, 0x04, 0x24, 0x48, 0x8B, 0x1C, 0x24,
        };

        zyemu::Context ctx{};
        ctx.setMode(ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_64);

        ASSERT_EQ(ctx.mapMemory(kCode, kPage, kRX), StatusCode::success);
        ASSERT_EQ(ctx.mapMemory(kStack - 4 * kPage, 4 * kPage, kRW), StatusCode::success);
        ASSERT_EQ(ctx.writeMem(kCode, kShellCode), StatusCode::success);

        auto th = ctx.createThread();
        ASSERT_EQ(ctx.setRegValue(th, x86::rip, kCode), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(th, x86::rsp, kStack - 0x100), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue<std::uint64_t>(th, x86::rax, 0xCAFEBABE12345678), StatusCode::success);

        ASSERT_EQ(ctx.step(th), StatusCode::success);
        ASSERT_EQ(ctx.step(th), StatusCode::success);

        std::uint64_t rbx{};
        ASSERT_EQ(ctx.getRegValue(th, x86::rbx, rbx), StatusCode::success);
        ASSERT_EQ(rbx, 0xCAFEBABE12345678u);

        std::uint64_t stackValue{};
        ASSERT_EQ(ctx.readMemValue(kStack - 0x100, stackValue), StatusCode::success);
        ASSERT_EQ(stackValue, 0xCAFEBABE12345678u);
    }

    TEST(MemoryPagesTests, contextFaultsOnUnmappedCode)
    {
        zyemu::Context ctx{};
        ctx.setMode(ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_64);

        auto th = ctx.createThread();
        ASSERT_EQ(ctx.setRegValue<std::uint64_t>(th, x86::rip, 0x400000), StatusCode::success);
        ASSERT_EQ(ctx.step(th), StatusCode::exceptionPageFault);
    }

    TEST(MemoryPagesTests, contextFaultsOnUnmappedData)
    {
        constexpr std::uint64_t kCode = 0x400000;
        constexpr std::uint8_t kShellCode[] = { 0x48, 0x8B, 0x03 };

        zyemu::Context ctx{};
        ctx.setMode(ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_64);
        ASSERT_EQ(ctx.mapMemory(kCode, kPage, kRX), StatusCode::success);
        ASSERT_EQ(ctx.writeMem(kCode, kShellCode), StatusCode::success);

        auto th = ctx.createThread();
        ASSERT_EQ(ctx.setRegValue(th, x86::rip, kCode), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue<std::uint64_t>(th, x86::rbx, 0x9000000), StatusCode::success);
        ASSERT_EQ(ctx.step(th), StatusCode::exceptionPageFault);

        std::uint64_t rip{};
        ASSERT_EQ(ctx.getRegValue(th, x86::rip, rip), StatusCode::success);
        ASSERT_EQ(rip, kCode);
    }

    TEST(MemoryPagesTests, readOnlyRejectsWrite)
    {
        Space space;
        ASSERT_EQ(space.map(kBase, kPage, kR), StatusCode::success);

        ASSERT_EQ(space.writeValue<std::uint64_t>(kBase, 1), StatusCode::exceptionPageFault);
        ASSERT_EQ(space.readValue<std::uint64_t>(kBase), 0u);
        ASSERT_EQ(getStats(space.state).distinctPages, 1u);
    }

    TEST(MemoryPagesTests, missingReadRejectsRead)
    {
        Space space;
        ASSERT_EQ(space.map(kBase, kPage, kW | kX), StatusCode::success);

        std::uint64_t value{};
        ASSERT_EQ(space.read(kBase, &value, sizeof(value)), StatusCode::exceptionPageFault);
        ASSERT_EQ(space.writeValue<std::uint64_t>(kBase, 1), StatusCode::success);
        ASSERT_EQ(space.read(kBase, &value, sizeof(value), kX), StatusCode::success);
        ASSERT_EQ(value, 1u);
    }

    TEST(MemoryPagesTests, noneProtectionAllowsOnlyHostAccess)
    {
        Space space;
        ASSERT_EQ(space.map(kBase, kPage, MemoryProtection::none), StatusCode::success);

        std::uint64_t value{ 0x77 };
        ASSERT_EQ(space.read(kBase, &value, sizeof(value)), StatusCode::exceptionPageFault);
        ASSERT_EQ(space.write(kBase, &value, sizeof(value)), StatusCode::exceptionPageFault);
        ASSERT_EQ(space.read(kBase, &value, sizeof(value), kX), StatusCode::exceptionPageFault);

        ASSERT_EQ(space.write(kBase, &value, sizeof(value), MemoryProtection::none), StatusCode::success);
        value = 0;
        ASSERT_EQ(space.read(kBase, &value, sizeof(value), MemoryProtection::none), StatusCode::success);
        ASSERT_EQ(value, 0x77u);
    }

    TEST(MemoryPagesTests, protectChangesPermissions)
    {
        Space space;
        ASSERT_EQ(space.map(kBase, 2 * kPage, kRW), StatusCode::success);
        ASSERT_EQ(space.writeValue<std::uint64_t>(kBase, 0x1234), StatusCode::success);

        ASSERT_EQ(space.protect(kBase, 2 * kPage, kR), StatusCode::success);
        ASSERT_EQ(space.writeValue<std::uint64_t>(kBase, 0x5678), StatusCode::exceptionPageFault);
        ASSERT_EQ(space.writeValue<std::uint64_t>(kBase + kPage, 0x5678), StatusCode::exceptionPageFault);
        ASSERT_EQ(space.readValue<std::uint64_t>(kBase), 0x1234u);

        ASSERT_EQ(space.protect(kBase, kPage, kRW), StatusCode::success);
        ASSERT_EQ(space.writeValue<std::uint64_t>(kBase, 0x5678), StatusCode::success);
        ASSERT_EQ(space.readValue<std::uint64_t>(kBase), 0x5678u);
        ASSERT_EQ(space.writeValue<std::uint64_t>(kBase + kPage, 0x5678), StatusCode::exceptionPageFault);
    }

    TEST(MemoryPagesTests, protectRejectsUnmappedRange)
    {
        Space space;
        ASSERT_EQ(space.map(kBase, kPage, kRW), StatusCode::success);

        ASSERT_EQ(space.protect(kBase, 2 * kPage, kR), StatusCode::invalidAddress);
        ASSERT_EQ(space.writeValue<std::uint64_t>(kBase, 1), StatusCode::success);
        ASSERT_EQ(space.protect(kBase + 1, kPage, kR), StatusCode::invalidAlignment);
    }

    TEST(MemoryPagesTests, remapChangesPermissions)
    {
        Space space;
        ASSERT_EQ(space.map(kBase, kPage, kRW), StatusCode::success);
        ASSERT_EQ(space.writeValue<std::uint32_t>(kBase, 0xABCD), StatusCode::success);

        ASSERT_EQ(space.map(kBase, kPage, kR), StatusCode::success);
        ASSERT_EQ(space.writeValue<std::uint32_t>(kBase, 1), StatusCode::exceptionPageFault);
        ASSERT_EQ(space.readValue<std::uint32_t>(kBase), 0xABCDu);
    }

    TEST(MemoryPagesTests, crossIntoReadOnlyWritesNothing)
    {
        Space space;
        ASSERT_EQ(space.map(kBase, kPage, kRW), StatusCode::success);
        ASSERT_EQ(space.map(kBase + kPage, kPage, kR), StatusCode::success);

        const std::uint64_t value{ 0xFFFFFFFFFFFFFFFF };
        ASSERT_EQ(space.writeValue(kBase + kPage - 4, value), StatusCode::exceptionPageFault);
        ASSERT_EQ(space.readValue<std::uint32_t>(kBase + kPage - 4), 0u);
        ASSERT_EQ(getStats(space.state).distinctPages, 1u);
    }

    TEST(MemoryPagesTests, copiedPageKeepsPermissions)
    {
        Space original;
        ASSERT_EQ(original.map(kBase, kPage, kRW), StatusCode::success);
        ASSERT_EQ(original.writeValue<std::uint64_t>(kBase, 1), StatusCode::success);

        Space shared;
        shareRoot(original, shared);

        ASSERT_EQ(shared.writeValue<std::uint64_t>(kBase, 2), StatusCode::success);

        std::uint64_t value{};
        ASSERT_EQ(shared.read(kBase, &value, sizeof(value), kX), StatusCode::exceptionPageFault);
        ASSERT_EQ(shared.readValue<std::uint64_t>(kBase), 2u);
    }

    TEST(MemoryPagesTests, sharedProtectKeepsOther)
    {
        Space original;
        ASSERT_EQ(original.map(kBase, kPage, kRW), StatusCode::success);

        Space shared;
        shareRoot(original, shared);

        ASSERT_EQ(shared.protect(kBase, kPage, kR), StatusCode::success);
        ASSERT_EQ(shared.writeValue<std::uint64_t>(kBase, 1), StatusCode::exceptionPageFault);
        ASSERT_EQ(original.writeValue<std::uint64_t>(kBase, 1), StatusCode::success);
        ASSERT_EQ(shared.readValue<std::uint64_t>(kBase), 0u);
    }

    TEST(MemoryPagesTests, contextFetchRequiresExecute)
    {
        constexpr std::uint64_t kCode = 0x400000;
        constexpr std::uint8_t kShellCode[] = { 0x90 };

        zyemu::Context ctx{};
        ctx.setMode(ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_64);
        ASSERT_EQ(ctx.mapMemory(kCode, kPage, kRW), StatusCode::success);
        ASSERT_EQ(ctx.writeMem(kCode, kShellCode), StatusCode::success);

        auto th = ctx.createThread();
        ASSERT_EQ(ctx.setRegValue(th, x86::rip, kCode), StatusCode::success);
        ASSERT_EQ(ctx.step(th), StatusCode::exceptionPageFault);

        ASSERT_EQ(ctx.protectMemory(kCode, kPage, kX), StatusCode::success);
        ASSERT_EQ(ctx.step(th), StatusCode::success);
    }

    TEST(MemoryPagesTests, contextRevokedExecuteStopsCachedCode)
    {
        constexpr std::uint64_t kCode = 0x400000;
        constexpr std::uint8_t kShellCode[] = { 0x90 };

        zyemu::Context ctx{};
        ctx.setMode(ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_64);
        ASSERT_EQ(ctx.mapMemory(kCode, kPage, kRX), StatusCode::success);
        ASSERT_EQ(ctx.writeMem(kCode, kShellCode), StatusCode::success);

        auto th = ctx.createThread();
        ASSERT_EQ(ctx.setRegValue(th, x86::rip, kCode), StatusCode::success);
        ASSERT_EQ(ctx.step(th), StatusCode::success);

        ASSERT_EQ(ctx.protectMemory(kCode, kPage, kR), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(th, x86::rip, kCode), StatusCode::success);
        ASSERT_EQ(ctx.step(th), StatusCode::exceptionPageFault);
    }

    TEST(MemoryPagesTests, contextGuestWriteToReadOnlyFaults)
    {
        constexpr std::uint64_t kCode = 0x400000;
        constexpr std::uint64_t kStack = 0x7000000;
        constexpr std::uint8_t kShellCode[] = { 0x48, 0x89, 0x04, 0x24 };

        zyemu::Context ctx{};
        ctx.setMode(ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_64);
        ASSERT_EQ(ctx.mapMemory(kCode, kPage, kRX), StatusCode::success);
        ASSERT_EQ(ctx.mapMemory(kStack - kPage, kPage, kR), StatusCode::success);
        ASSERT_EQ(ctx.writeMem(kCode, kShellCode), StatusCode::success);

        auto th = ctx.createThread();
        ASSERT_EQ(ctx.setRegValue(th, x86::rip, kCode), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(th, x86::rsp, kStack - 0x100), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue<std::uint64_t>(th, x86::rax, 0x1234), StatusCode::success);
        ASSERT_EQ(ctx.step(th), StatusCode::exceptionPageFault);

        std::uint64_t rip{};
        ASSERT_EQ(ctx.getRegValue(th, x86::rip, rip), StatusCode::success);
        ASSERT_EQ(rip, kCode);

        std::uint64_t stackValue{ 1 };
        ASSERT_EQ(ctx.readMemValue(kStack - 0x100, stackValue), StatusCode::success);
        ASSERT_EQ(stackValue, 0u);
    }
} // namespace zyemu::tests
