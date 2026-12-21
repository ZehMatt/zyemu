#include "testing.hpp"

#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <cpuid.h>
#endif

#include <array>
#include <cstdint>
#include <span>
#include <zyemu/zyemu.hpp>

namespace zyemu::tests
{
    namespace
    {
        constexpr std::uint64_t kCodeBase = 0x0000000140001000;
        constexpr std::uint64_t kDataBase = kCodeBase + 0x1000;
        constexpr std::size_t kPageSize = 0x1000;

        constexpr std::uint64_t kFlagsBase = 0x202;
        constexpr std::uint64_t kFlagZF = 0x40;
        constexpr std::uint64_t kFlagTF = 0x100;
        constexpr std::uint64_t kFlagAC = 0x40000;

        struct StepMachine
        {
            Context ctx{};
            ThreadId tid{};

            StepMachine(std::span<const std::uint8_t> code, std::uint64_t flags)
            {
                ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
                ctx.mapMemory(kCodeBase, kPageSize, MemoryProtection::read | MemoryProtection::execute);
                ctx.mapMemory(kDataBase, kPageSize, MemoryProtection::read | MemoryProtection::write);
                ctx.writeMem(kCodeBase, code);
                tid = ctx.createThread();
                ctx.setRegValue(tid, x86::rip, kCodeBase);
                ctx.setRegValue(tid, x86::rsp, kDataBase + kPageSize - 0x100);
                ctx.setRegValue(tid, x86::rflags, flags);
            }

            StatusCode step()
            {
                return ctx.step(tid);
            }

            std::uint64_t reg(Reg r)
            {
                std::uint64_t value{};
                ctx.getRegValue(tid, r, value);
                return value;
            }

            void setReg(Reg r, std::uint64_t value)
            {
                ctx.setRegValue(tid, r, value);
            }
        };

        StatusCode ZYEMU_FASTCALL skipNopHook(Context& ctx, ThreadId tid, std::uint64_t ip, void*)
        {
            return ctx.setRegValue(tid, x86::rip, ip + 1);
        }
    } // namespace

    TEST(SingleStepTests, noTrapWithoutTrapFlag)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x01, 0xD8 });
        StepMachine m(code, kFlagsBase);
        m.setReg(x86::rax, 1);
        m.setReg(x86::rbx, 2);

        ASSERT_EQ(m.step(), StatusCode::success);
        ASSERT_EQ(m.reg(x86::rax), 3u);
        ASSERT_EQ(m.reg(x86::rip), kCodeBase + code.size());
    }

    TEST(SingleStepTests, trapFlagTrapsAfterInstruction)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x01, 0xD8 });
        StepMachine m(code, kFlagsBase | kFlagTF);
        m.setReg(x86::rax, 1);
        m.setReg(x86::rbx, 2);

        ASSERT_EQ(m.step(), StatusCode::exceptionSingleStep);
        ASSERT_EQ(m.reg(x86::rax), 3u);
        ASSERT_EQ(m.reg(x86::rip), kCodeBase + code.size());
        ASSERT_EQ(m.reg(x86::rflags) & kFlagTF, kFlagTF);
    }

    TEST(SingleStepTests, nopIgnoresUnmappedOperand)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x0F, 0x1F, 0x44, 0x00, 0x00 });
        StepMachine m(code, kFlagsBase | kFlagZF);
        m.setReg(x86::rax, 0);
        ASSERT_EQ(m.step(), StatusCode::success);
        ASSERT_EQ(m.reg(x86::rip), kCodeBase + code.size());
        ASSERT_EQ(m.reg(x86::rflags), kFlagsBase | kFlagZF);
    }

    TEST(SingleStepTests, trapFlagTrapsOnCachedInstruction)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x01, 0xD8 });
        StepMachine m(code, kFlagsBase | kFlagTF);
        m.setReg(x86::rax, 1);
        m.setReg(x86::rbx, 2);

        ASSERT_EQ(m.step(), StatusCode::exceptionSingleStep);
        m.setReg(x86::rip, kCodeBase);
        ASSERT_EQ(m.step(), StatusCode::exceptionSingleStep);
        ASSERT_EQ(m.reg(x86::rax), 5u);
        ASSERT_EQ(m.reg(x86::rip), kCodeBase + code.size());
    }

    TEST(SingleStepTests, trapFlagPreservedAcrossFlagWrites)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x29, 0xC0 });
        StepMachine m(code, kFlagsBase | kFlagTF);
        m.setReg(x86::rax, 5);

        ASSERT_EQ(m.step(), StatusCode::exceptionSingleStep);
        ASSERT_EQ(m.reg(x86::rax), 0u);
        const auto flags = m.reg(x86::rflags);
        ASSERT_EQ(flags & kFlagZF, kFlagZF);
        ASSERT_EQ(flags & kFlagTF, kFlagTF);
    }

    TEST(SingleStepTests, alignmentCheckFlagPreservedAcrossFlagWrites)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x29, 0xC0 });
        StepMachine m(code, kFlagsBase | kFlagAC);
        m.setReg(x86::rax, 5);

        ASSERT_EQ(m.step(), StatusCode::success);
        const auto flags = m.reg(x86::rflags);
        ASSERT_EQ(flags & kFlagZF, kFlagZF);
        ASSERT_EQ(flags & kFlagAC, kFlagAC);
    }

    TEST(SingleStepTests, conditionalBranchTraps)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x74, 0x10 });
        StepMachine m(code, kFlagsBase | kFlagTF | kFlagZF);

        ASSERT_EQ(m.step(), StatusCode::exceptionSingleStep);
        ASSERT_EQ(m.reg(x86::rip), kCodeBase + code.size() + 0x10);
    }

    TEST(SingleStepTests, stringCompareTrapsAndKeepsTrapFlag)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0xAE });
        StepMachine m(code, kFlagsBase | kFlagTF);
        const auto data = std::to_array<std::uint8_t>({ 0x41 });
        m.ctx.writeMem(kDataBase, data);
        m.setReg(x86::rax, 0x41);
        m.setReg(x86::rdi, kDataBase);

        ASSERT_EQ(m.step(), StatusCode::exceptionSingleStep);
        ASSERT_EQ(m.reg(x86::rdi), kDataBase + 1);
        const auto flags = m.reg(x86::rflags);
        ASSERT_EQ(flags & kFlagZF, kFlagZF);
        ASSERT_EQ(flags & kFlagTF, kFlagTF);
    }

    TEST(SingleStepTests, popfqSettingTrapFlagTrapsAfterNextInstruction)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x9D, 0x90 });
        StepMachine m(code, kFlagsBase);
        const auto rsp = m.reg(x86::rsp);
        const std::array<std::uint64_t, 1> stackValue{ kFlagsBase | kFlagTF };
        m.ctx.writeMem(rsp, std::as_bytes(std::span{ stackValue }));

        ASSERT_EQ(m.step(), StatusCode::success);
        ASSERT_EQ(m.reg(x86::rflags) & kFlagTF, kFlagTF);

        ASSERT_EQ(m.step(), StatusCode::exceptionSingleStep);
        ASSERT_EQ(m.reg(x86::rip), kCodeBase + 2);
    }

    TEST(SingleStepTests, xgetbvReadsXcr0)
    {
#if defined(_MSC_VER)
        int regs[4]{};
        __cpuid(regs, 1);
        const auto ecx = regs[2];
#else
        unsigned eax{}, ebx{}, ecx{}, edx{};
        if (!__get_cpuid(1, &eax, &ebx, &ecx, &edx))
            return;
#endif
        if ((ecx & (1u << 27)) == 0)
            return;

        constexpr auto code = std::to_array<std::uint8_t>({ 0x0F, 0x01, 0xD0 });
        StepMachine m(code, kFlagsBase | kFlagZF);
        m.setReg(x86::rcx, 0);
        ASSERT_EQ(m.step(), StatusCode::success);
        ASSERT_EQ(m.reg(x86::rip), kCodeBase + code.size());
        ASSERT_EQ(m.reg(x86::rax) & 1u, 1u);
    }

    TEST(SingleStepTests, popfqClearingTrapFlagStillTraps)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x9D, 0x90 });
        StepMachine m(code, kFlagsBase | kFlagTF);
        const auto rsp = m.reg(x86::rsp);
        const std::array<std::uint64_t, 1> stackValue{ kFlagsBase };
        m.ctx.writeMem(rsp, std::as_bytes(std::span{ stackValue }));

        ASSERT_EQ(m.step(), StatusCode::exceptionSingleStep);
        ASSERT_EQ(m.reg(x86::rflags) & kFlagTF, 0u);

        ASSERT_EQ(m.step(), StatusCode::success);
        ASSERT_EQ(m.reg(x86::rip), kCodeBase + 2);
    }

    TEST(SingleStepTests, faultTakesPrecedenceOverTrap)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x48, 0x8B, 0x04, 0x25, 0x00, 0x00, 0x01, 0x00 });
        StepMachine m(code, kFlagsBase | kFlagTF);

        ASSERT_EQ(m.step(), StatusCode::exceptionPageFault);
        ASSERT_EQ(m.reg(x86::rip), kCodeBase);
    }

    TEST(SingleStepTests, instructionHookTraps)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x90 });
        StepMachine m(code, kFlagsBase | kFlagTF);
        m.ctx.setInstructionHook(ZYDIS_MNEMONIC_NOP, skipNopHook, nullptr);

        ASSERT_EQ(m.step(), StatusCode::exceptionSingleStep);
        ASSERT_EQ(m.reg(x86::rip), kCodeBase + 1);
    }

} // namespace zyemu::tests
