#include "memory.hpp"
#include "testing.hpp"

#include <vector>
#include <zyemu/zyemu.hpp>

namespace zyemu::tests
{
    namespace
    {
        struct AccessRecord
        {
            std::uint64_t address{};
            MemoryAccessType type{};
        };

        struct AccessLog
        {
            std::vector<AccessRecord> reads;
            std::vector<AccessRecord> writes;
        };

        StatusCode ZYEMU_FASTCALL logRead(
            Context& ctx, ThreadId tid, std::uint64_t address, void* dst, std::size_t size, MemoryAccessType accessType,
            void* userData)
        {
            static_cast<AccessLog*>(userData)->reads.push_back({ address, accessType });
            return memory::readHandler(ctx, tid, address, dst, size, accessType, nullptr);
        }

        StatusCode ZYEMU_FASTCALL logWrite(
            Context& ctx, ThreadId tid, std::uint64_t address, const void* src, std::size_t size, MemoryAccessType accessType,
            void* userData)
        {
            static_cast<AccessLog*>(userData)->writes.push_back({ address, accessType });
            return memory::writeHandler(ctx, tid, address, src, size, accessType, nullptr);
        }

        bool isCodeAddress(std::uint64_t address)
        {
            return address >= memory::kShellCodeBaseAddress
                && address < memory::kShellCodeBaseAddress + sizeof(memory::kShellCode);
        }
    } // namespace

    TEST(EmulationTests, testMemoryRead)
    {
        constexpr std::uint8_t kTestShellCode[] = {
            0x48,
            0x8B,
            0x04,
            0x24, // mov rax, qword ptr ss:[rsp]
        };

        std::memcpy(memory::kShellCode, kTestShellCode, sizeof(kTestShellCode));

        std::uint64_t testValue{ 0x1AF20384ECAB27F };
        std::memcpy(memory::kStackSpace + memory::kStackBaseOffset, &testValue, sizeof(testValue));

        zyemu::Context ctx{};
        ctx.setMode(ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(memory::readHandler, nullptr);
        ctx.setMemWriteHandler(memory::writeHandler, nullptr);

        auto th1 = ctx.createThread();

        ASSERT_EQ(ctx.setRegValue(th1, x86::rsp, memory::kStackBase), zyemu::StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(th1, x86::rip, memory::kShellCodeBaseAddress), zyemu::StatusCode::success);

        auto status = ctx.step(th1);
        ASSERT_EQ(status, zyemu::StatusCode::success);

        std::uint64_t rip{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rip, rip), zyemu::StatusCode::success);

        ASSERT_EQ(rip, memory::kShellCodeBaseAddress + sizeof(kTestShellCode));

        std::uint64_t rax{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rax, rax), zyemu::StatusCode::success);

        ASSERT_EQ(rax, testValue);
    }

    TEST(EmulationTests, testMemoryReadInvalid)
    {
        constexpr std::uint8_t kTestShellCode[] = {
            0x48,
            0x8B,
            0x04,
            0x24, // mov rax, qword ptr ss:[rsp]
        };

        std::memcpy(memory::kShellCode, kTestShellCode, sizeof(kTestShellCode));

        zyemu::Context ctx{};
        ctx.setMode(ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(memory::readHandler, nullptr);
        ctx.setMemWriteHandler(memory::writeHandler, nullptr);

        auto th1 = ctx.createThread();

        std::uint64_t val{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rax, val), zyemu::StatusCode::success);

        ASSERT_EQ(ctx.setRegValue(th1, x86::rsp, 0ULL), zyemu::StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(th1, x86::rip, memory::kShellCodeBaseAddress), zyemu::StatusCode::success);

        auto status = ctx.step(th1);
        ASSERT_EQ(status, zyemu::StatusCode::invalidMemory);

        std::uint64_t rip{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rip, rip), zyemu::StatusCode::success);

        ASSERT_EQ(rip, memory::kShellCodeBaseAddress);

        std::uint64_t rax{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rax, rax), zyemu::StatusCode::success);

        ASSERT_EQ(rax, 0);
    }

    TEST(EmulationTests, testMemoryWrite)
    {
        constexpr std::uint8_t kTestShellCode[] = {
            0x48,
            0x89,
            0x04,
            0x24, // mov qword ptr ss:[rsp], rax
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

        std::uint64_t testValue{ 0x1AF20384ECAB27F };
        ASSERT_EQ(ctx.setRegValue(th1, x86::rax, testValue), zyemu::StatusCode::success);

        auto status = ctx.step(th1);
        ASSERT_EQ(status, zyemu::StatusCode::success);

        std::uint64_t rip{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rip, rip), zyemu::StatusCode::success);

        ASSERT_EQ(rip, memory::kShellCodeBaseAddress + sizeof(kTestShellCode));

        std::uint64_t rax{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rax, rax), zyemu::StatusCode::success);

        ASSERT_EQ(rax, testValue);

        std::uint64_t stackValue{};
        std::memcpy(&stackValue, memory::kStackSpace + memory::kStackBaseOffset, sizeof(stackValue));

        ASSERT_EQ(stackValue, testValue);
    }

    TEST(EmulationTests, testMemoryReadWrite)
    {
        constexpr std::uint8_t kTestShellCode[] = {
            0x48,
            0x01,
            0x04,
            0x24, // add qword ptr ss:[rsp], rax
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

        std::uint64_t testValueRax{ 0x1AF20384ECAB27F };
        ASSERT_EQ(ctx.setRegValue(th1, x86::rax, testValueRax), zyemu::StatusCode::success);

        std::uint64_t testValueStack{ 0x1234567890ABCDEF };
        ASSERT_EQ(ctx.writeMemValue(memory::kStackBase, testValueStack), zyemu::StatusCode::success);

        auto status = ctx.step(th1);
        ASSERT_EQ(status, zyemu::StatusCode::success);

        std::uint64_t rip{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rip, rip), zyemu::StatusCode::success);

        ASSERT_EQ(rip, memory::kShellCodeBaseAddress + sizeof(kTestShellCode));

        std::uint64_t rax{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rax, rax), zyemu::StatusCode::success);

        ASSERT_EQ(rax, testValueRax);

        std::uint64_t stackValue{};
        std::memcpy(&stackValue, memory::kStackSpace + memory::kStackBaseOffset, sizeof(stackValue));

        std::uint64_t expectedValue = testValueStack + testValueRax;
        ASSERT_EQ(stackValue, expectedValue);
    }

    TEST(EmulationTests, testPushRax)
    {
        constexpr std::uint8_t kTestShellCode[] = {
            0x50 // push rax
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

        std::uint64_t testValue{ 0x1122334455667788ULL };
        ASSERT_EQ(ctx.setRegValue(th1, x86::rax, testValue), zyemu::StatusCode::success);

        auto status = ctx.step(th1);
        ASSERT_EQ(status, zyemu::StatusCode::success);

        std::uint64_t rsp{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rsp, rsp), zyemu::StatusCode::success);
        ASSERT_EQ(rsp, memory::kStackBase - 8);

        std::uint64_t stackValue{};
        std::memcpy(&stackValue, memory::kStackSpace + memory::kStackBaseOffset - 8, sizeof(stackValue));
        ASSERT_EQ(stackValue, testValue);
    }

    TEST(EmulationTests, testPopRax)
    {
        constexpr std::uint8_t kTestShellCode[] = {
            0x58 // pop rax
        };

        std::memcpy(memory::kShellCode, kTestShellCode, sizeof(kTestShellCode));
        std::memset(memory::kStackSpace, 0xCC, sizeof(memory::kStackSpace));

        zyemu::Context ctx{};
        ctx.setMode(ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(memory::readHandler, nullptr);
        ctx.setMemWriteHandler(memory::writeHandler, nullptr);

        auto th1 = ctx.createThread();

        std::uint64_t testValue{ 0xAABBCCDDEEFF0011ULL };
        std::memcpy(memory::kStackSpace + memory::kStackBaseOffset - 8, &testValue, sizeof(testValue));

        ASSERT_EQ(ctx.setRegValue(th1, x86::rsp, memory::kStackBase - 8), zyemu::StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(th1, x86::rip, memory::kShellCodeBaseAddress), zyemu::StatusCode::success);

        auto status = ctx.step(th1);
        ASSERT_EQ(status, zyemu::StatusCode::success);

        std::uint64_t rsp{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rsp, rsp), zyemu::StatusCode::success);
        ASSERT_EQ(rsp, memory::kStackBase);

        std::uint64_t rax{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rax, rax), zyemu::StatusCode::success);
        ASSERT_EQ(rax, testValue);
    }

    TEST(EmulationTests, testLodsb)
    {
        constexpr std::uint8_t kTestShellCode[] = {
            0xAC, // lodsb
        };

        std::memcpy(memory::kShellCode, kTestShellCode, sizeof(kTestShellCode));

        zyemu::Context ctx{};
        ctx.setMode(ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(memory::readHandler, nullptr);
        ctx.setMemWriteHandler(memory::writeHandler, nullptr);

        auto th1 = ctx.createThread();

        std::uint8_t testValue = 0x42;
        std::uint64_t sourceAddr = memory::kStackBase + 0x100;
        std::memcpy(memory::kStackSpace + 0x100 + memory::kStackBaseOffset, &testValue, sizeof(testValue));

        ASSERT_EQ(ctx.setRegValue(th1, x86::rsi, sourceAddr), zyemu::StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(th1, x86::rip, memory::kShellCodeBaseAddress), zyemu::StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(th1, x86::rax, 0xFFFFFFFFFFFFFF00ULL), zyemu::StatusCode::success);

        auto status = ctx.step(th1);
        ASSERT_EQ(status, zyemu::StatusCode::success);

        std::uint64_t rip{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rip, rip), zyemu::StatusCode::success);
        ASSERT_EQ(rip, memory::kShellCodeBaseAddress + sizeof(kTestShellCode));

        std::uint64_t rax{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rax, rax), zyemu::StatusCode::success);
        ASSERT_EQ(static_cast<std::uint8_t>(rax), testValue);
        ASSERT_EQ(rax & 0xFFFFFFFFFFFFFF00ULL, 0xFFFFFFFFFFFFFF00ULL);

        std::uint64_t rsi{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rsi, rsi), zyemu::StatusCode::success);
        ASSERT_EQ(rsi, sourceAddr + 1);
    }

    TEST(EmulationTests, testLodsbDf)
    {
        constexpr std::uint8_t kTestShellCode[] = {
            0xAC, // lodsb
        };

        std::memcpy(memory::kShellCode, kTestShellCode, sizeof(kTestShellCode));

        zyemu::Context ctx{};
        ctx.setMode(ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(memory::readHandler, nullptr);
        ctx.setMemWriteHandler(memory::writeHandler, nullptr);

        auto th1 = ctx.createThread();

        std::uint8_t testValue = 0x42;
        std::uint64_t sourceAddr = memory::kStackBase + 0x100;
        std::memcpy(memory::kStackSpace + 0x100 + memory::kStackBaseOffset, &testValue, sizeof(testValue));

        ASSERT_EQ(ctx.setRegValue(th1, x86::rip, memory::kShellCodeBaseAddress), zyemu::StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(th1, x86::rsi, sourceAddr), zyemu::StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(th1, x86::rax, 0xFFFFFFFFFFFFFF00ULL), zyemu::StatusCode::success);

        std::uint32_t flags = (1u << 10); // DF.
        ASSERT_EQ(ctx.setRegValue(th1, x86::eflags, flags), zyemu::StatusCode::success);

        auto status = ctx.step(th1);
        ASSERT_EQ(status, zyemu::StatusCode::success);

        std::uint64_t rip{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rip, rip), zyemu::StatusCode::success);
        ASSERT_EQ(rip, memory::kShellCodeBaseAddress + sizeof(kTestShellCode));

        std::uint64_t rax{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rax, rax), zyemu::StatusCode::success);
        ASSERT_EQ(static_cast<std::uint8_t>(rax), testValue);
        ASSERT_EQ(rax & 0xFFFFFFFFFFFFFF00ULL, 0xFFFFFFFFFFFFFF00ULL);

        std::uint64_t rsi{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rsi, rsi), zyemu::StatusCode::success);
        ASSERT_EQ(rsi, sourceAddr - 1);
    }

    TEST(EmulationTests, testStosb)
    {
        constexpr std::uint8_t kTestShellCode[] = {
            0xAA, // stosb
        };
        std::memcpy(memory::kShellCode, kTestShellCode, sizeof(kTestShellCode));
        zyemu::Context ctx{};
        ctx.setMode(ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(memory::readHandler, nullptr);
        ctx.setMemWriteHandler(memory::writeHandler, nullptr);
        auto th1 = ctx.createThread();

        std::uint8_t testValue = 0x42;
        std::uint64_t destAddr = memory::kStackBase + 0x200;

        // Clear destination area
        std::memset(memory::kStackSpace + 0x200 + memory::kStackBaseOffset, 0xCC, 16);

        ASSERT_EQ(ctx.setRegValue(th1, x86::rip, memory::kShellCodeBaseAddress), zyemu::StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(th1, x86::rdi, destAddr), zyemu::StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(th1, x86::al, testValue), zyemu::StatusCode::success);

        auto status = ctx.step(th1);
        ASSERT_EQ(status, zyemu::StatusCode::success);

        std::uint64_t rip{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rip, rip), zyemu::StatusCode::success);
        ASSERT_EQ(rip, memory::kShellCodeBaseAddress + sizeof(kTestShellCode));

        // Check that the value was stored at the destination
        std::uint8_t storedValue{};
        ASSERT_EQ(ctx.readMemValue(destAddr, storedValue), zyemu::StatusCode::success);
        ASSERT_EQ(storedValue, testValue);

        // Check that RDI was incremented by 1
        std::uint64_t rdi{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rdi, rdi), zyemu::StatusCode::success);
        ASSERT_EQ(rdi, destAddr + 1);

        // Verify RAX wasn't modified
        std::uint64_t rax{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rax, rax), zyemu::StatusCode::success);
        ASSERT_EQ(static_cast<std::uint8_t>(rax), testValue);
    }

    TEST(EmulationTests, testStosbDf)
    {
        constexpr std::uint8_t kTestShellCode[] = {
            0xAA, // stosb
        };
        std::memcpy(memory::kShellCode, kTestShellCode, sizeof(kTestShellCode));
        zyemu::Context ctx{};
        ctx.setMode(ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(memory::readHandler, nullptr);
        ctx.setMemWriteHandler(memory::writeHandler, nullptr);
        auto th1 = ctx.createThread();

        std::uint8_t testValue = 0x42;
        std::uint64_t destAddr = memory::kStackBase + 0x200;

        // Clear destination area
        std::memset(memory::kStackSpace + 0x200 + memory::kStackBaseOffset, 0xCC, 16);

        ASSERT_EQ(ctx.setRegValue(th1, x86::rip, memory::kShellCodeBaseAddress), zyemu::StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(th1, x86::rdi, destAddr), zyemu::StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(th1, x86::al, testValue), zyemu::StatusCode::success);

        std::uint32_t flags = (1u << 10); // DF
        ASSERT_EQ(ctx.setRegValue(th1, x86::eflags, flags), zyemu::StatusCode::success);

        auto status = ctx.step(th1);
        ASSERT_EQ(status, zyemu::StatusCode::success);

        std::uint64_t rip{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rip, rip), zyemu::StatusCode::success);
        ASSERT_EQ(rip, memory::kShellCodeBaseAddress + sizeof(kTestShellCode));

        // Check that the value was stored at the destination
        std::uint8_t storedValue{};
        std::memcpy(&storedValue, memory::kStackSpace + 0x200 + memory::kStackBaseOffset, sizeof(storedValue));
        ASSERT_EQ(storedValue, testValue);

        // Check that RDI was decremented by 1 (due to direction flag)
        std::uint64_t rdi{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rdi, rdi), zyemu::StatusCode::success);
        ASSERT_EQ(rdi, destAddr - 1);

        // Verify RAX wasn't modified
        std::uint64_t rax{};
        ASSERT_EQ(ctx.getRegValue(th1, x86::rax, rax), zyemu::StatusCode::success);
        ASSERT_EQ(static_cast<std::uint8_t>(rax), testValue);
    }

    TEST(EmulationTests, testCmpxchg16bMemory)
    {
        constexpr std::uint8_t code[] = {
            0xF0, 0x49, 0x0F, 0xC7, 0x0B, // lock cmpxchg16b [r11]
            0x49, 0x0F, 0xC7, 0x0B,       // cmpxchg16b [r11]
        };
        std::memcpy(memory::kShellCode, code, sizeof(code));
        std::uint64_t data[] = { 11, 22 };
        auto* const dst = memory::kStackSpace + memory::kStackBaseOffset;
        std::memcpy(dst, data, sizeof(data));

        Context ctx{};
        ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(memory::readHandler, nullptr);
        ctx.setMemWriteHandler(memory::writeHandler, nullptr);
        auto thread = ctx.createThread();
        ASSERT_EQ(ctx.setRegValue(thread, x86::rip, memory::kShellCodeBaseAddress), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(thread, x86::r11, memory::kStackBase), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(thread, x86::rax, std::uint64_t{ 0 }), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(thread, x86::rdx, std::uint64_t{ 0 }), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(thread, x86::rbx, std::uint64_t{ 33 }), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(thread, x86::rcx, std::uint64_t{ 44 }), StatusCode::success);

        // A mismatch loads both halves into RDX:RAX. The retry must succeed.
        for (const bool match : { false, true })
        {
            ASSERT_EQ(ctx.step(thread), StatusCode::success);
            std::uint64_t lo{}, hi{}, flags{}, ip{};
            ASSERT_EQ(ctx.getRegValue(thread, x86::rax, lo), StatusCode::success);
            ASSERT_EQ(ctx.getRegValue(thread, x86::rdx, hi), StatusCode::success);
            ASSERT_EQ(ctx.getRegValue(thread, x86::rflags, flags), StatusCode::success);
            ASSERT_EQ(ctx.getRegValue(thread, x86::rip, ip), StatusCode::success);
            ASSERT_EQ(lo, 11ULL);
            ASSERT_EQ(hi, 22ULL);
            ASSERT_EQ((flags & 0x40) != 0, match);
            ASSERT_EQ(ip, memory::kShellCodeBaseAddress + (match ? sizeof(code) : 5));
            std::memcpy(data, dst, sizeof(data));
            ASSERT_EQ(data[0], match ? 33ULL : 11ULL);
            ASSERT_EQ(data[1], match ? 44ULL : 22ULL);
        }
    }

    TEST(EmulationTests, testMemoryAccessTypeRead)
    {
        constexpr std::uint8_t kTestShellCode[] = { 0x48, 0x8B, 0x04, 0x24 };
        std::memcpy(memory::kShellCode, kTestShellCode, sizeof(kTestShellCode));

        AccessLog log;
        Context ctx{};
        ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(logRead, &log);
        ctx.setMemWriteHandler(logWrite, &log);

        const auto tid = ctx.createThread();
        ASSERT_EQ(ctx.setRegValue(tid, x86::rsp, memory::kStackBase), StatusCode::success);

        for (int i = 0; i < 2; ++i)
        {
            ASSERT_EQ(ctx.setRegValue(tid, x86::rip, memory::kShellCodeBaseAddress), StatusCode::success);
            ASSERT_EQ(ctx.step(tid), StatusCode::success);
        }

        std::size_t fetches{};
        std::size_t dataReads{};
        for (const auto& read : log.reads)
        {
            if (isCodeAddress(read.address))
            {
                ASSERT_EQ(read.type, MemoryAccessType::instruction);
                ++fetches;
            }
            else
            {
                ASSERT_EQ(read.address, memory::kStackBase);
                ASSERT_EQ(read.type, MemoryAccessType::data);
                ++dataReads;
            }
        }

        ASSERT_EQ(fetches >= 2, true);
        ASSERT_EQ(dataReads, std::size_t{ 2 });
        ASSERT_EQ(log.writes.size(), std::size_t{ 0 });
    }

    TEST(EmulationTests, testMemoryAccessTypeWrite)
    {
        constexpr std::uint8_t kTestShellCode[] = { 0x48, 0x89, 0x04, 0x24 };
        std::memcpy(memory::kShellCode, kTestShellCode, sizeof(kTestShellCode));

        AccessLog log;
        Context ctx{};
        ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(logRead, &log);
        ctx.setMemWriteHandler(logWrite, &log);

        const auto tid = ctx.createThread();
        ASSERT_EQ(ctx.setRegValue(tid, x86::rsp, memory::kStackBase), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(tid, x86::rip, memory::kShellCodeBaseAddress), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(tid, x86::rax, 0x1122334455667788ULL), StatusCode::success);
        ASSERT_EQ(ctx.step(tid), StatusCode::success);

        ASSERT_EQ(log.writes.size(), std::size_t{ 1 });
        ASSERT_EQ(log.writes[0].address, memory::kStackBase);
        ASSERT_EQ(log.writes[0].type, MemoryAccessType::data);
    }

    TEST(EmulationTests, testMemoryAccessTypeDirect)
    {
        AccessLog log;
        Context ctx{};
        ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(logRead, &log);
        ctx.setMemWriteHandler(logWrite, &log);

        const std::uint64_t value = 0xA5A5A5A55A5A5A5AULL;
        ASSERT_EQ(ctx.writeMemValue(memory::kStackBase, value), StatusCode::success);

        std::uint64_t readBack{};
        ASSERT_EQ(ctx.readMemValue(memory::kStackBase, readBack), StatusCode::success);
        ASSERT_EQ(readBack, value);

        ASSERT_EQ(log.writes.size(), std::size_t{ 1 });
        ASSERT_EQ(log.writes[0].address, memory::kStackBase);
        ASSERT_EQ(log.writes[0].type, MemoryAccessType::direct);

        ASSERT_EQ(log.reads.size(), std::size_t{ 1 });
        ASSERT_EQ(log.reads[0].address, memory::kStackBase);
        ASSERT_EQ(log.reads[0].type, MemoryAccessType::direct);
    }

    TEST(EmulationTests, testSegmentBaseRead)
    {
        constexpr std::uint8_t kTestShellCode[] = { 0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00 };
        std::memcpy(memory::kShellCode, kTestShellCode, sizeof(kTestShellCode));

        const std::uint64_t value = 0x0123456789ABCDEFULL;
        std::memcpy(memory::kStackSpace + memory::kStackBaseOffset, &value, sizeof(value));

        AccessLog log;
        Context ctx{};
        ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(logRead, &log);
        ctx.setMemWriteHandler(logWrite, &log);

        const auto tid = ctx.createThread();
        ASSERT_EQ(ctx.setRegValue(tid, x86::rip, memory::kShellCodeBaseAddress), StatusCode::success);
        ASSERT_EQ(ctx.setSegmentBase(tid, x86::gs, memory::kStackBase - 0x30), StatusCode::success);
        ASSERT_EQ(ctx.step(tid), StatusCode::success);

        std::uint64_t rax{};
        ASSERT_EQ(ctx.getRegValue(tid, x86::rax, rax), StatusCode::success);
        ASSERT_EQ(rax, value);

        std::size_t dataReads{};
        for (const auto& read : log.reads)
        {
            if (read.type == MemoryAccessType::data)
            {
                ASSERT_EQ(read.address, memory::kStackBase);
                ++dataReads;
            }
        }
        ASSERT_EQ(dataReads, std::size_t{ 1 });
    }

    TEST(EmulationTests, testSegmentBaseWrite)
    {
        constexpr std::uint8_t kTestShellCode[] = { 0x64, 0x48, 0x89, 0x03 };
        std::memcpy(memory::kShellCode, kTestShellCode, sizeof(kTestShellCode));

        AccessLog log;
        Context ctx{};
        ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(logRead, &log);
        ctx.setMemWriteHandler(logWrite, &log);

        const auto tid = ctx.createThread();
        ASSERT_EQ(ctx.setRegValue(tid, x86::rip, memory::kShellCodeBaseAddress), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(tid, x86::rax, 0xFEDCBA9876543210ULL), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(tid, x86::rbx, memory::kStackBaseOffset), StatusCode::success);
        ASSERT_EQ(ctx.setSegmentBase(tid, x86::fs, memory::kStackAddress), StatusCode::success);
        ASSERT_EQ(ctx.step(tid), StatusCode::success);

        ASSERT_EQ(log.writes.size(), std::size_t{ 1 });
        ASSERT_EQ(log.writes[0].address, memory::kStackBase);

        std::uint64_t written{};
        std::memcpy(&written, memory::kStackSpace + memory::kStackBaseOffset, sizeof(written));
        ASSERT_EQ(written, 0xFEDCBA9876543210ULL);
    }

    TEST(EmulationTests, testSegmentBaseApi)
    {
        Context ctx{};
        ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
        const auto tid = ctx.createThread();

        ASSERT_EQ(ctx.setSegmentBase(tid, x86::gs, 0x7FF600001000ULL), StatusCode::success);
        const auto gsBase = ctx.getSegmentBase(tid, x86::gs);
        ASSERT_EQ(gsBase.hasValue(), true);
        ASSERT_EQ(gsBase.getValue(), 0x7FF600001000ULL);

        ASSERT_EQ(ctx.setSegmentBase(tid, x86::ds, 0x1000), StatusCode::invalidSegment);
        const auto dsBase = ctx.getSegmentBase(tid, x86::ds);
        ASSERT_EQ(dsBase.hasValue(), true);
        ASSERT_EQ(dsBase.getValue(), std::uint64_t{ 0 });
    }

    TEST(EmulationTests, testSegmentBaseInstructions)
    {
        constexpr std::uint8_t kTestShellCode[] = { 0xF3, 0x48, 0x0F, 0xAE, 0xD8, 0xF3, 0x48, 0x0F, 0xAE, 0xCB };
        std::memcpy(memory::kShellCode, kTestShellCode, sizeof(kTestShellCode));

        Context ctx{};
        ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(memory::readHandler, nullptr);
        ctx.setMemWriteHandler(memory::writeHandler, nullptr);

        const auto tid = ctx.createThread();
        ASSERT_EQ(ctx.setRegValue(tid, x86::rip, memory::kShellCodeBaseAddress), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(tid, x86::rax, 0x00007FF612345000ULL), StatusCode::success);

        ASSERT_EQ(ctx.step(tid), StatusCode::success);
        const auto gsBase = ctx.getSegmentBase(tid, x86::gs);
        ASSERT_EQ(gsBase.hasValue(), true);
        ASSERT_EQ(gsBase.getValue(), 0x00007FF612345000ULL);

        ASSERT_EQ(ctx.step(tid), StatusCode::success);
        std::uint64_t rbx{};
        ASSERT_EQ(ctx.getRegValue(tid, x86::rbx, rbx), StatusCode::success);
        ASSERT_EQ(rbx, 0x00007FF612345000ULL);
    }

    TEST(EmulationTests, testSegmentBaseWriteNonCanonical)
    {
        constexpr std::uint8_t kTestShellCode[] = { 0xF3, 0x48, 0x0F, 0xAE, 0xD0 };
        std::memcpy(memory::kShellCode, kTestShellCode, sizeof(kTestShellCode));

        Context ctx{};
        ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(memory::readHandler, nullptr);
        ctx.setMemWriteHandler(memory::writeHandler, nullptr);

        const auto tid = ctx.createThread();
        ASSERT_EQ(ctx.setRegValue(tid, x86::rip, memory::kShellCodeBaseAddress), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(tid, x86::rax, 0x0001000000000000ULL), StatusCode::success);
        ASSERT_EQ(ctx.setSegmentBase(tid, x86::fs, 0x1000), StatusCode::success);

        ASSERT_EQ(ctx.step(tid), StatusCode::exceptionGeneralProtection);

        std::uint64_t rip{};
        ASSERT_EQ(ctx.getRegValue(tid, x86::rip, rip), StatusCode::success);
        ASSERT_EQ(rip, memory::kShellCodeBaseAddress);
        ASSERT_EQ(ctx.getSegmentBase(tid, x86::fs).getValue(), std::uint64_t{ 0x1000 });
    }

    TEST(EmulationTests, testSegmentBaseRead32)
    {
        constexpr std::uint8_t kTestShellCode[] = { 0xF3, 0x0F, 0xAE, 0xC0 };
        std::memcpy(memory::kShellCode, kTestShellCode, sizeof(kTestShellCode));

        Context ctx{};
        ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(memory::readHandler, nullptr);
        ctx.setMemWriteHandler(memory::writeHandler, nullptr);

        const auto tid = ctx.createThread();
        ASSERT_EQ(ctx.setRegValue(tid, x86::rip, memory::kShellCodeBaseAddress), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(tid, x86::rax, 0xFFFFFFFFFFFFFFFFULL), StatusCode::success);
        ASSERT_EQ(ctx.setSegmentBase(tid, x86::fs, 0x0000000123456789ULL), StatusCode::success);

        ASSERT_EQ(ctx.step(tid), StatusCode::success);
        std::uint64_t rax{};
        ASSERT_EQ(ctx.getRegValue(tid, x86::rax, rax), StatusCode::success);
        ASSERT_EQ(rax, 0x0000000023456789ULL);
    }

    TEST(EmulationTests, testSegmentOverrideLods)
    {
        constexpr std::uint8_t kTestShellCode[] = { 0x65, 0x48, 0xAD };
        std::memcpy(memory::kShellCode, kTestShellCode, sizeof(kTestShellCode));

        const std::uint64_t value = 0x1122334455667788ULL;
        std::memcpy(memory::kStackSpace + memory::kStackBaseOffset, &value, sizeof(value));

        Context ctx{};
        ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(memory::readHandler, nullptr);
        ctx.setMemWriteHandler(memory::writeHandler, nullptr);

        const auto tid = ctx.createThread();
        ASSERT_EQ(ctx.setRegValue(tid, x86::rip, memory::kShellCodeBaseAddress), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(tid, x86::rsi, memory::kStackBaseOffset), StatusCode::success);
        ASSERT_EQ(ctx.setSegmentBase(tid, x86::gs, memory::kStackAddress), StatusCode::success);
        ASSERT_EQ(ctx.step(tid), StatusCode::success);

        std::uint64_t rax{};
        std::uint64_t rsi{};
        ASSERT_EQ(ctx.getRegValue(tid, x86::rax, rax), StatusCode::success);
        ASSERT_EQ(ctx.getRegValue(tid, x86::rsi, rsi), StatusCode::success);
        ASSERT_EQ(rax, value);
        ASSERT_EQ(rsi, memory::kStackBaseOffset + 8);
    }

    TEST(EmulationTests, testSegmentOverrideMovs)
    {
        constexpr std::uint8_t kTestShellCode[] = { 0x65, 0x48, 0xA5 };
        std::memcpy(memory::kShellCode, kTestShellCode, sizeof(kTestShellCode));

        const std::uint64_t value = 0x8877665544332211ULL;
        std::memcpy(memory::kStackSpace + memory::kStackBaseOffset, &value, sizeof(value));

        Context ctx{};
        ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
        ctx.setMemReadHandler(memory::readHandler, nullptr);
        ctx.setMemWriteHandler(memory::writeHandler, nullptr);

        const auto tid = ctx.createThread();
        ASSERT_EQ(ctx.setRegValue(tid, x86::rip, memory::kShellCodeBaseAddress), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(tid, x86::rsi, memory::kStackBaseOffset), StatusCode::success);
        ASSERT_EQ(ctx.setRegValue(tid, x86::rdi, memory::kStackBase + 0x40), StatusCode::success);
        ASSERT_EQ(ctx.setSegmentBase(tid, x86::gs, memory::kStackAddress), StatusCode::success);
        ASSERT_EQ(ctx.step(tid), StatusCode::success);

        std::uint64_t copied{};
        std::memcpy(&copied, memory::kStackSpace + memory::kStackBaseOffset + 0x40, sizeof(copied));
        ASSERT_EQ(copied, value);

        std::uint64_t rsi{};
        std::uint64_t rdi{};
        ASSERT_EQ(ctx.getRegValue(tid, x86::rsi, rsi), StatusCode::success);
        ASSERT_EQ(ctx.getRegValue(tid, x86::rdi, rdi), StatusCode::success);
        ASSERT_EQ(rsi, memory::kStackBaseOffset + 8);
        ASSERT_EQ(rdi, memory::kStackBase + 0x48);
    }

} // namespace zyemu::tests
