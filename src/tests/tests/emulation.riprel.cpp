#include "testing.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <zyemu/zyemu.hpp>

namespace zyemu::tests
{
    namespace
    {
        constexpr std::uint64_t kCodeBase = 0x0000000140001000;
        constexpr std::uint64_t kDataBase = kCodeBase + 0x1000;
        constexpr std::uint64_t kHighCodeBase = 0x00007FF700000000;
        constexpr std::size_t kPageSize = 0x1000;

        struct RipRelMachine
        {
            Context ctx{};
            ThreadId tid{};
            std::uint64_t codeBase{};

            explicit RipRelMachine(std::uint64_t base)
                : codeBase(base)
            {
                ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
                ctx.mapMemory(base, kPageSize, MemoryProtection::read | MemoryProtection::execute);
                ctx.mapMemory(base + kPageSize, kPageSize, MemoryProtection::read | MemoryProtection::write);
                tid = ctx.createThread();
            }

            StatusCode run(std::span<const std::uint8_t> code)
            {
                ctx.writeMem(codeBase, code);
                ctx.setRegValue(tid, x86::rip, codeBase);
                return ctx.step(tid);
            }

            std::uint64_t reg(Reg r)
            {
                std::uint64_t value{};
                ctx.getRegValue(tid, r, value);
                return value;
            }
        };

        std::int32_t dispTo(std::uint64_t target, std::uint64_t nextIp)
        {
            return static_cast<std::int32_t>(static_cast<std::int64_t>(target - nextIp));
        }

        template<std::size_t N>
        std::array<std::uint8_t, N> withDisp(std::array<std::uint8_t, N> code, std::size_t offset, std::int32_t disp)
        {
            std::memcpy(code.data() + offset, &disp, sizeof(disp));
            return code;
        }
    } // namespace

    TEST(RipRelativeTests, lea64Above2GB)
    {
        RipRelMachine m(kCodeBase);
        const auto code = withDisp(std::to_array<std::uint8_t>({ 0x48, 0x8D, 0x05, 0, 0, 0, 0 }), 3, 0x100);

        ASSERT_EQ(m.run(code), StatusCode::success);
        ASSERT_EQ(m.reg(x86::rax), kCodeBase + code.size() + 0x100);
        ASSERT_EQ(m.reg(x86::rip), kCodeBase + code.size());
    }

    TEST(RipRelativeTests, lea32TruncatesAbove2GB)
    {
        RipRelMachine m(kCodeBase);
        m.ctx.setRegValue<std::uint64_t>(m.tid, x86::rax, 0xFFFFFFFFFFFFFFFF);
        const auto code = withDisp(std::to_array<std::uint8_t>({ 0x8D, 0x05, 0, 0, 0, 0 }), 2, 0x100);

        ASSERT_EQ(m.run(code), StatusCode::success);
        ASSERT_EQ(m.reg(x86::rax), (kCodeBase + code.size() + 0x100) & 0xFFFFFFFF);
    }

    TEST(RipRelativeTests, leaNegativeDispHighAddress)
    {
        RipRelMachine m(kHighCodeBase);
        const auto code = withDisp(std::to_array<std::uint8_t>({ 0x48, 0x8D, 0x0D, 0, 0, 0, 0 }), 3, -0x10);

        ASSERT_EQ(m.run(code), StatusCode::success);
        ASSERT_EQ(m.reg(x86::rcx), kHighCodeBase + code.size() - 0x10);
    }

    TEST(RipRelativeTests, loadAbove2GB)
    {
        RipRelMachine m(kCodeBase);
        const std::uint64_t value{ 0x1122334455667788 };
        ASSERT_EQ(m.ctx.writeMemValue(kDataBase + 0x40, value), StatusCode::success);

        constexpr std::size_t kLength = 7;
        const auto code = withDisp(
            std::to_array<std::uint8_t>({ 0x48, 0x8B, 0x05, 0, 0, 0, 0 }), 3, dispTo(kDataBase + 0x40, kCodeBase + kLength));

        ASSERT_EQ(m.run(code), StatusCode::success);
        ASSERT_EQ(m.reg(x86::rax), value);
    }

    TEST(RipRelativeTests, storeAbove2GB)
    {
        RipRelMachine m(kCodeBase);
        m.ctx.setRegValue<std::uint64_t>(m.tid, x86::rcx, 0xCAFEBABEDEADBEEF);

        constexpr std::size_t kLength = 7;
        const auto code = withDisp(
            std::to_array<std::uint8_t>({ 0x48, 0x89, 0x0D, 0, 0, 0, 0 }), 3, dispTo(kDataBase + 0x80, kCodeBase + kLength));

        ASSERT_EQ(m.run(code), StatusCode::success);

        std::uint64_t stored{};
        ASSERT_EQ(m.ctx.readMemValue(kDataBase + 0x80, stored), StatusCode::success);
        ASSERT_EQ(stored, 0xCAFEBABEDEADBEEFu);
    }

    TEST(RipRelativeTests, readModifyWriteAbove2GB)
    {
        RipRelMachine m(kCodeBase);
        ASSERT_EQ(m.ctx.writeMemValue<std::uint64_t>(kDataBase + 0x100, 40), StatusCode::success);

        constexpr std::size_t kLength = 8;
        const auto code = withDisp(
            std::to_array<std::uint8_t>({ 0x48, 0x83, 0x05, 0, 0, 0, 0, 0x02 }), 3,
            dispTo(kDataBase + 0x100, kCodeBase + kLength));

        ASSERT_EQ(m.run(code), StatusCode::success);

        std::uint64_t result{};
        ASSERT_EQ(m.ctx.readMemValue(kDataBase + 0x100, result), StatusCode::success);
        ASSERT_EQ(result, 42u);
    }

    TEST(RipRelativeTests, storeToReadOnlyFaultsAbove2GB)
    {
        RipRelMachine m(kCodeBase);

        constexpr std::size_t kLength = 7;
        const auto code = withDisp(
            std::to_array<std::uint8_t>({ 0x48, 0x89, 0x05, 0, 0, 0, 0 }), 3, dispTo(kCodeBase + 0x200, kCodeBase + kLength));

        ASSERT_EQ(m.run(code), StatusCode::exceptionPageFault);
        ASSERT_EQ(m.reg(x86::rip), kCodeBase);
    }
} // namespace zyemu::tests
