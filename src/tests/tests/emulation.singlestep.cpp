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

        void checkPrefetchIgnoresOperand(std::span<const std::uint8_t> code)
        {
            StepMachine m(code, kFlagsBase | kFlagZF);
            m.setReg(x86::r9, 0);

            ASSERT_EQ(m.step(), StatusCode::success);
            ASSERT_EQ(m.reg(x86::rip), kCodeBase + code.size());
            ASSERT_EQ(m.reg(x86::rflags), kFlagsBase | kFlagZF);
            ASSERT_EQ(m.reg(x86::r9), 0u);
        }

        void checkStore(std::span<const std::uint8_t> code, Reg source, std::size_t sourceOffset, std::size_t length)
        {
            constexpr std::size_t kWindowLead = 0x10;

            StepMachine m(code, kFlagsBase);
            const auto windowBase = m.reg(x86::rsp) + 0x60 - kWindowLead;

            std::array<std::uint8_t, 32> value{};
            for (std::size_t i = 0; i < value.size(); ++i)
            {
                value[i] = static_cast<std::uint8_t>(0x10 + i);
            }
            const auto regBytes = ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, source.value) / 8;
            ASSERT_EQ(m.ctx.setRegData(m.tid, source, std::as_bytes(std::span{ value }).first(regBytes)), StatusCode::success);

            std::array<std::uint8_t, 0x40> bytes{};
            bytes.fill(0xA5);
            ASSERT_EQ(m.ctx.writeMem(windowBase, bytes), StatusCode::success);

            ASSERT_EQ(m.step(), StatusCode::success);
            ASSERT_EQ(m.reg(x86::rip), kCodeBase + code.size());

            ASSERT_EQ(m.ctx.readMem(windowBase, bytes), StatusCode::success);
            for (std::size_t i = 0; i < bytes.size(); ++i)
            {
                const bool stored = i >= kWindowLead && i < kWindowLead + length;
                const std::uint8_t expected = stored ? value[sourceOffset + i - kWindowLead] : std::uint8_t{ 0xA5 };
                ASSERT_EQ(bytes[i], expected);
            }
        }
    } // namespace

    TEST(SingleStepTests, leaveReadsGuestFrame)
    {
        constexpr std::array<std::uint8_t, 2> bytes{ 0x66, 0xC9 };
        constexpr std::array<std::uint8_t, 8> saved{ 0x34, 0x12, 0, 0, 0, 0, 0, 0 };
        for (const bool narrow : { false, true })
        {
            const auto code = std::span{ bytes }.subspan(narrow ? 0 : 1);
            StepMachine m(code, kFlagsBase | kFlagZF);
            m.setReg(x86::rbp, kDataBase);
            ASSERT_EQ(m.ctx.writeMem(kDataBase, saved), StatusCode::success);
            ASSERT_EQ(m.step(), StatusCode::success);
            ASSERT_EQ(m.reg(x86::rsp), kDataBase + (narrow ? 2 : 8));
            ASSERT_EQ(m.reg(x86::rbp), narrow ? ((kDataBase & ~0xFFFFULL) | 0x1234) : 0x1234ULL);
            ASSERT_EQ(m.reg(x86::rip), kCodeBase + code.size());
            ASSERT_EQ(m.reg(x86::rflags), kFlagsBase | kFlagZF);
        }
    }

    TEST(SingleStepTests, leaveFaultKeepsGuestFrame)
    {
        constexpr std::array<std::uint8_t, 1> code{ 0xC9 };
        StepMachine m(code, kFlagsBase);
        const auto sp = m.reg(x86::rsp);
        m.setReg(x86::rbp, 0);
        ASSERT_EQ(m.step() != StatusCode::success, true);
        ASSERT_EQ(m.reg(x86::rsp), sp);
        ASSERT_EQ(m.reg(x86::rbp), 0u);
        ASSERT_EQ(m.reg(x86::rip), kCodeBase);
    }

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

    TEST(SingleStepTests, movAxSsReadsGuestSelector)
    {
        constexpr std::array<std::uint8_t, 3> code{ 0x66, 0x8C, 0xD0 };
        StepMachine m(code, kFlagsBase | kFlagZF);
        for (const std::uint16_t value : { 0x53, 0x63 })
        {
            m.setReg(x86::rip, kCodeBase);
            m.setReg(x86::rax, 0x12345678ABCDFEDCULL);
            ASSERT_EQ(m.ctx.setRegValue(m.tid, x86::ss, value), StatusCode::success);
            ASSERT_EQ(m.step(), StatusCode::success);
            ASSERT_EQ(m.reg(x86::rax), 0x12345678ABCD0000ULL | value);
            ASSERT_EQ(m.reg(x86::rip), kCodeBase + code.size());
            ASSERT_EQ(m.reg(x86::rflags), kFlagsBase | kFlagZF);
        }
    }

    TEST(SingleStepTests, movWideSelectorZeroExtends)
    {
        constexpr std::array<std::uint8_t, 3> bytes{ 0x48, 0x8C, 0xC8 };
        for (const bool wide : { false, true })
        {
            const auto code = std::span{ bytes }.subspan(wide ? 0 : 1);
            StepMachine m(code, kFlagsBase);
            m.setReg(x86::rax, ~0ULL);
            ASSERT_EQ(m.ctx.setRegValue(m.tid, x86::cs, std::uint16_t{ 0x43 }), StatusCode::success);
            ASSERT_EQ(m.step(), StatusCode::success);
            ASSERT_EQ(m.reg(x86::rax), 0x43ULL);
            ASSERT_EQ(m.reg(x86::rip), kCodeBase + code.size());
        }
    }

    TEST(SingleStepTests, movAxReadsEachSegmentSelector)
    {
        const std::array<std::pair<Reg, std::uint8_t>, 6> cases{ {
            { x86::es, 0xC0 },
            { x86::cs, 0xC8 },
            { x86::ss, 0xD0 },
            { x86::ds, 0xD8 },
            { x86::fs, 0xE0 },
            { x86::gs, 0xE8 },
        } };
        for (std::size_t i = 0; i < cases.size(); ++i)
        {
            const auto [seg, modrm] = cases[i];
            const std::array<std::uint8_t, 3> code{ 0x66, 0x8C, modrm };
            StepMachine m(code, kFlagsBase);
            const auto value = static_cast<std::uint16_t>(0x1000 + i * 0x11);
            m.setReg(x86::rax, 0x12345678ABCDFEDCULL);
            ASSERT_EQ(m.ctx.setRegValue(m.tid, seg, value), StatusCode::success);
            ASSERT_EQ(m.step(), StatusCode::success);
            ASSERT_EQ(m.reg(x86::rax), 0x12345678ABCD0000ULL | value);
            ASSERT_EQ(m.reg(x86::rip), kCodeBase + code.size());
        }
    }

    TEST(SingleStepTests, movMemFromSegmentWritesSixteenBits)
    {
        constexpr std::array<std::uint8_t, 5> bytes{ 0x66, 0x8C, 0x54, 0x24, 0x60 };
        for (const bool prefixed : { false, true })
        {
            const auto code = std::span{ bytes }.subspan(prefixed ? 0 : 1);
            StepMachine m(code, kFlagsBase);
            const auto address = m.reg(x86::rsp) + 0x60;
            std::array<std::uint8_t, 8> memory{};
            memory.fill(0xA5);
            ASSERT_EQ(m.ctx.writeMem(address, memory), StatusCode::success);
            ASSERT_EQ(m.ctx.setRegValue(m.tid, x86::ss, std::uint16_t{ 0x2B }), StatusCode::success);

            ASSERT_EQ(m.step(), StatusCode::success);
            ASSERT_EQ(m.reg(x86::rip), kCodeBase + code.size());

            ASSERT_EQ(m.ctx.readMem(address, memory), StatusCode::success);
            for (std::size_t i = 0; i < memory.size(); ++i)
            {
                const std::uint8_t expected = i == 0 ? std::uint8_t{ 0x2B } : (i == 1 ? std::uint8_t{ 0 } : std::uint8_t{ 0xA5 });
                ASSERT_EQ(memory[i], expected);
            }
        }
    }

    TEST(SingleStepTests, pushSegmentZeroExtendsSelector)
    {
        const std::array<std::pair<Reg, std::uint8_t>, 2> cases{ { { x86::fs, 0xA0 }, { x86::gs, 0xA8 } } };
        for (const auto [seg, opcode] : cases)
        {
            const std::array<std::uint8_t, 2> code{ 0x0F, opcode };
            StepMachine m(code, kFlagsBase);
            const auto rsp = m.reg(x86::rsp);
            std::array<std::uint8_t, 16> stack{};
            stack.fill(0xA5);
            ASSERT_EQ(m.ctx.writeMem(rsp - 16, stack), StatusCode::success);
            ASSERT_EQ(m.ctx.setRegValue(m.tid, seg, std::uint16_t{ 0x1234 }), StatusCode::success);

            ASSERT_EQ(m.step(), StatusCode::success);
            ASSERT_EQ(m.reg(x86::rsp), rsp - 8);
            ASSERT_EQ(m.reg(x86::rip), kCodeBase + code.size());

            ASSERT_EQ(m.ctx.readMem(rsp - 16, stack), StatusCode::success);
            const std::array<std::uint8_t, 8> expected{ 0x34, 0x12, 0, 0, 0, 0, 0, 0 };
            for (std::size_t i = 0; i < stack.size(); ++i)
            {
                ASSERT_EQ(stack[i], i < 8 ? std::uint8_t{ 0xA5 } : expected[i - 8]);
            }
        }
    }

    TEST(SingleStepTests, pushSegmentWithOperandSizePrefixPushesWord)
    {
        constexpr std::array<std::uint8_t, 3> code{ 0x66, 0x0F, 0xA0 };
        StepMachine m(code, kFlagsBase);
        const auto rsp = m.reg(x86::rsp);
        std::array<std::uint8_t, 4> stack{};
        stack.fill(0xA5);
        ASSERT_EQ(m.ctx.writeMem(rsp - 4, stack), StatusCode::success);
        ASSERT_EQ(m.ctx.setRegValue(m.tid, x86::fs, std::uint16_t{ 0x1234 }), StatusCode::success);

        ASSERT_EQ(m.step(), StatusCode::success);
        ASSERT_EQ(m.reg(x86::rsp), rsp - 2);

        ASSERT_EQ(m.ctx.readMem(rsp - 4, stack), StatusCode::success);
        ASSERT_EQ(stack[0], 0xA5u);
        ASSERT_EQ(stack[1], 0xA5u);
        ASSERT_EQ(stack[2], 0x34u);
        ASSERT_EQ(stack[3], 0x12u);
    }

    TEST(SingleStepTests, popSegmentWritesSelector)
    {
        const std::array<std::pair<Reg, std::uint8_t>, 2> cases{ { { x86::fs, 0xA1 }, { x86::gs, 0xA9 } } };
        for (const auto [seg, opcode] : cases)
        {
            const std::array<std::uint8_t, 2> code{ 0x0F, opcode };
            StepMachine m(code, kFlagsBase);
            const auto rsp = m.reg(x86::rsp);
            const std::array<std::uint64_t, 1> stackValue{ 0x1122334455667788ULL };
            ASSERT_EQ(m.ctx.writeMem(rsp, std::as_bytes(std::span{ stackValue })), StatusCode::success);

            ASSERT_EQ(m.step(), StatusCode::success);
            ASSERT_EQ(m.reg(x86::rsp), rsp + 8);
            ASSERT_EQ(m.reg(x86::rip), kCodeBase + code.size());

            std::uint16_t selector{};
            ASSERT_EQ(m.ctx.getRegValue(m.tid, seg, selector), StatusCode::success);
            ASSERT_EQ(selector, std::uint16_t{ 0x7788 });
        }
    }

    TEST(SingleStepTests, popSegmentWithOperandSizePrefixPopsWord)
    {
        constexpr std::array<std::uint8_t, 3> code{ 0x66, 0x0F, 0xA9 };
        StepMachine m(code, kFlagsBase);
        const auto rsp = m.reg(x86::rsp);
        const std::array<std::uint16_t, 1> stackValue{ 0x4321 };
        ASSERT_EQ(m.ctx.writeMem(rsp, std::as_bytes(std::span{ stackValue })), StatusCode::success);

        ASSERT_EQ(m.step(), StatusCode::success);
        ASSERT_EQ(m.reg(x86::rsp), rsp + 2);

        std::uint16_t selector{};
        ASSERT_EQ(m.ctx.getRegValue(m.tid, x86::gs, selector), StatusCode::success);
        ASSERT_EQ(selector, std::uint16_t{ 0x4321 });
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

    TEST(SingleStepTests, scalarStoresPreserveAdjacentBytes)
    {
        constexpr auto code = std::to_array<std::uint8_t>(
            { 0xF2, 0x0F, 0x11, 0x44, 0x24, 0x60, 0xF3, 0x0F, 0x11, 0x44, 0x24, 0x68 });
        StepMachine m(code, kFlagsBase | kFlagZF);
        const auto address = m.reg(x86::rsp) + 0x60;
        const std::array<std::uint64_t, 2> input{ 0x7FF0000087654321ULL, ~0ULL };
        std::array<std::uint8_t, 16> bytes{};
        bytes.fill(0xA5);
        ASSERT_EQ(m.ctx.setRegValue(m.tid, x86::xmm0, input), StatusCode::success);
        ASSERT_EQ(m.ctx.writeMem(address, bytes), StatusCode::success);
        ASSERT_EQ(m.step(), StatusCode::success);
        ASSERT_EQ(m.ctx.readMem(address, bytes), StatusCode::success);
        ASSERT_EQ(bytes[8], 0xA5u);
        ASSERT_EQ(m.step(), StatusCode::success);
        ASSERT_EQ(m.reg(x86::rip), kCodeBase + code.size());
        ASSERT_EQ(m.ctx.readMem(address, bytes), StatusCode::success);
        for (std::size_t i = 0; i < bytes.size(); ++i)
        {
            const auto expected = i < 12 ? (input[0] >> ((i % 8) * 8)) & 0xFF : 0xA5;
            ASSERT_EQ(bytes[i], expected);
        }
    }

    TEST(SimdStoreTests, movqStoreXmm)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x66, 0x0F, 0xD6, 0x44, 0x24, 0x60 });
        checkStore(code, x86::xmm0, 0, 8);
    }

    TEST(SimdStoreTests, movupsStoreXmm)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x0F, 0x11, 0x44, 0x24, 0x60 });
        checkStore(code, x86::xmm0, 0, 16);
    }

    TEST(SimdStoreTests, vmovssStore)
    {
        if (!platform::supportsAVX())
            return;

        constexpr auto code = std::to_array<std::uint8_t>({ 0xC5, 0xFA, 0x11, 0x44, 0x24, 0x60 });
        checkStore(code, x86::xmm0, 0, 4);
    }

    TEST(SimdStoreTests, vmovsdStore)
    {
        if (!platform::supportsAVX())
            return;

        constexpr auto code = std::to_array<std::uint8_t>({ 0xC5, 0xFB, 0x11, 0x44, 0x24, 0x60 });
        checkStore(code, x86::xmm0, 0, 8);
    }

    TEST(SimdStoreTests, vmovupsStoreYmm)
    {
        if (!platform::supportsAVX())
            return;

        constexpr auto code = std::to_array<std::uint8_t>({ 0xC5, 0xFC, 0x11, 0x44, 0x24, 0x60 });
        checkStore(code, x86::ymm0, 0, 32);
    }

    TEST(SimdStoreTests, movdStoreXmm)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x66, 0x0F, 0x7E, 0x44, 0x24, 0x60 });
        checkStore(code, x86::xmm0, 0, 4);
    }

    TEST(SimdStoreTests, movqGprFormStoreXmm)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x66, 0x48, 0x0F, 0x7E, 0x44, 0x24, 0x60 });
        checkStore(code, x86::xmm0, 0, 8);
    }

    TEST(SimdStoreTests, pextrbStore)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x66, 0x0F, 0x3A, 0x14, 0x44, 0x24, 0x60, 0x03 });
        checkStore(code, x86::xmm0, 3, 1);
    }

    TEST(SimdStoreTests, pextrwStore)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x66, 0x0F, 0x3A, 0x15, 0x44, 0x24, 0x60, 0x01 });
        checkStore(code, x86::xmm0, 2, 2);
    }

    TEST(SimdStoreTests, pextrdStore)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x66, 0x0F, 0x3A, 0x16, 0x44, 0x24, 0x60, 0x02 });
        checkStore(code, x86::xmm0, 8, 4);
    }

    TEST(SimdStoreTests, pextrqStore)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x66, 0x48, 0x0F, 0x3A, 0x16, 0x44, 0x24, 0x60, 0x01 });
        checkStore(code, x86::xmm0, 8, 8);
    }

    TEST(SimdStoreTests, extractpsStore)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x66, 0x0F, 0x3A, 0x17, 0x44, 0x24, 0x60, 0x02 });
        checkStore(code, x86::xmm0, 8, 4);
    }

    TEST(SimdStoreTests, movlpsStore)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x0F, 0x13, 0x44, 0x24, 0x60 });
        checkStore(code, x86::xmm0, 0, 8);
    }

    TEST(SimdStoreTests, movhpsStore)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x0F, 0x17, 0x44, 0x24, 0x60 });
        checkStore(code, x86::xmm0, 8, 8);
    }

    TEST(SimdStoreTests, movntpsStore)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x0F, 0x2B, 0x44, 0x24, 0x60 });
        checkStore(code, x86::xmm0, 0, 16);
    }

    TEST(SimdStoreTests, movntdqStore)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x66, 0x0F, 0xE7, 0x44, 0x24, 0x60 });
        checkStore(code, x86::xmm0, 0, 16);
    }

    TEST(SimdStoreTests, movntiStore)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x0F, 0xC3, 0x44, 0x24, 0x60 });
        checkStore(code, x86::eax, 0, 4);
    }

    TEST(PrefetchTests, prefetchIgnoresUnmappedOperand)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x41, 0x0F, 0x0D, 0x01 });
        checkPrefetchIgnoresOperand(code);
    }

    TEST(PrefetchTests, prefetchwIgnoresUnmappedOperand)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x41, 0x0F, 0x0D, 0x09 });
        checkPrefetchIgnoresOperand(code);
    }

    TEST(PrefetchTests, prefetchwt1IgnoresUnmappedOperand)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x41, 0x0F, 0x0D, 0x11 });
        checkPrefetchIgnoresOperand(code);
    }

    TEST(PrefetchTests, prefetchntaIgnoresUnmappedOperand)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x41, 0x0F, 0x18, 0x01 });
        checkPrefetchIgnoresOperand(code);
    }

    TEST(PrefetchTests, prefetcht0IgnoresUnmappedOperand)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x41, 0x0F, 0x18, 0x09 });
        checkPrefetchIgnoresOperand(code);
    }

    TEST(PrefetchTests, prefetcht1IgnoresUnmappedOperand)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x41, 0x0F, 0x18, 0x11 });
        checkPrefetchIgnoresOperand(code);
    }

    TEST(PrefetchTests, prefetcht2IgnoresUnmappedOperand)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x41, 0x0F, 0x18, 0x19 });
        checkPrefetchIgnoresOperand(code);
    }

} // namespace zyemu::tests
