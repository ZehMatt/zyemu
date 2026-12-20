#include "memory.hpp"
#include "testing.hpp"

#include <zyemu/zyemu.hpp>

namespace zyemu::tests
{
    TEST(EmulationTests, testGuestTrapFlagIsolation)
    {
        constexpr std::uint8_t kTestShellCode[] = { 0xFF, 0xC0 }; // inc eax
        std::memcpy(memory::kShellCode, kTestShellCode, sizeof(kTestShellCode));

        zyemu::Context ctx{};
        ctx.setMode(ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(memory::readHandler, nullptr);
        const auto thread = ctx.createThread();
        ASSERT_EQ(ctx.setRegValue(thread, x86::rip, memory::kShellCodeBaseAddress), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(thread, x86::rax, std::uint64_t{ 0xFFFFFFFF }), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(thread, x86::rflags, std::uint64_t{ 0x303 }), StatusCode::success);

        ASSERT_EQ(ctx.step(thread), StatusCode::success);
        std::uint64_t value{};
        ASSERT_EQ(ctx.getRegValue(thread, x86::rax, value), StatusCode::success);
        ASSERT_EQ(value, 0);
        ASSERT_EQ(ctx.getRegValue(thread, x86::rflags, value), StatusCode::success);
        ASSERT_EQ(value & 0x141, 0x141); // Preserve TF and CF, set ZF.
    }

    TEST(EmulationTests, testPushfq)
    {
        constexpr std::uint8_t kTestShellCode[] = {
            0x9C // pushfq
        };

        std::memcpy(memory::kShellCode, kTestShellCode, sizeof(kTestShellCode));
        std::memset(memory::kStackSpace, 0xCC, sizeof(memory::kStackSpace));

        zyemu::Context ctx{};
        ctx.setMode(ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(memory::readHandler, nullptr);
        ctx.setMemWriteHandler(memory::writeHandler, nullptr);

        auto th1 = ctx.createThread();

        ASSERT_EQ(ctx.setRegValue(th1, x86::rsp, memory::kStackBase), zyemu::StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(th1, x86::rip, memory::kShellCodeBaseAddress), zyemu::StatusCode::success);

        std::uint64_t testFlags{ 0x202 };
        ASSERT_EQ(ctx.setRegValue(th1, x86::rflags, testFlags), zyemu::StatusCode::success);

        auto status = ctx.step(th1);
        ASSERT_EQ(status, zyemu::StatusCode::success);

        std::uint64_t rsp{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rsp, rsp), zyemu::StatusCode::success);
        ASSERT_EQ(rsp, memory::kStackBase - 8);

        std::uint64_t stackValue{};
        std::memcpy(&stackValue, memory::kStackSpace + memory::kStackBaseOffset - 8, sizeof(stackValue));
        ASSERT_EQ(stackValue, testFlags);
    }

    TEST(EmulationTests, testPopfq)
    {
        constexpr std::uint8_t kTestShellCode[] = {
            0x9D // popfq
        };

        std::memcpy(memory::kShellCode, kTestShellCode, sizeof(kTestShellCode));
        std::memset(memory::kStackSpace, 0xCC, sizeof(memory::kStackSpace));

        zyemu::Context ctx{};
        ctx.setMode(ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(memory::readHandler, nullptr);
        ctx.setMemWriteHandler(memory::writeHandler, nullptr);

        auto th1 = ctx.createThread();

        std::uint64_t testFlags{ 0x202 };
        std::memcpy(memory::kStackSpace + memory::kStackBaseOffset - 8, &testFlags, sizeof(testFlags));

        ASSERT_EQ(ctx.setRegValue(th1, x86::rsp, memory::kStackBase - 8), zyemu::StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(th1, x86::rip, memory::kShellCodeBaseAddress), zyemu::StatusCode::success);

        auto status = ctx.step(th1);
        ASSERT_EQ(status, zyemu::StatusCode::success);

        std::uint64_t rsp{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rsp, rsp), zyemu::StatusCode::success);
        ASSERT_EQ(rsp, memory::kStackBase);

        std::uint64_t flagsValue{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rflags, flagsValue), zyemu::StatusCode::success);
        ASSERT_EQ(flagsValue, testFlags);
    }

} // namespace zyemu::tests
