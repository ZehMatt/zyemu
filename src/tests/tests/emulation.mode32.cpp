#include "memory.hpp"
#include "testing.hpp"

#include <array>
#include <cstring>
#include <span>
#include <zyemu/zyemu.hpp>

namespace zyemu::tests
{
    namespace
    {
        constexpr std::uint32_t kCode32 = static_cast<std::uint32_t>(memory::kShellCodeBaseAddress);
        constexpr std::uint32_t kStack32 = static_cast<std::uint32_t>(memory::kStackBase);

        constexpr std::array<Reg, 8> kPushAllOrder = {
            x86::eax, x86::ecx, x86::edx, x86::ebx, x86::esp, x86::ebp, x86::esi, x86::edi,
        };

        struct Machine32
        {
            Context ctx{};
            ThreadId tid{};

            explicit Machine32(std::span<const std::uint8_t> code)
            {
                std::memcpy(memory::kShellCode, code.data(), code.size());
                ctx.setMode(ZYDIS_MACHINE_MODE_LONG_COMPAT_32);
                ctx.setMemReadHandler(memory::readHandler, nullptr);
                ctx.setMemWriteHandler(memory::writeHandler, nullptr);
                tid = ctx.createThread();
                ctx.setRegValue(tid, Reg{ ZYDIS_REGISTER_EIP }, kCode32);
                ctx.setRegValue(tid, x86::esp, kStack32);
            }

            std::uint32_t reg(Reg r)
            {
                std::uint32_t value{};
                ctx.getRegValue(tid, r, value);
                return value;
            }

            void setReg(Reg r, std::uint32_t value)
            {
                ctx.setRegValue(tid, r, value);
            }
        };

        std::uint8_t* stackAt(std::uint32_t address)
        {
            return memory::kStackSpace + (address - memory::kStackAddress);
        }
    } // namespace

    TEST(Mode32Tests, addRegisters)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x01, 0xD8 });
        Machine32 m(code);
        m.setReg(x86::eax, 0x7FFFFFFF);
        m.setReg(x86::ebx, 2);

        ASSERT_EQ(m.ctx.step(m.tid), StatusCode::success);
        ASSERT_EQ(m.reg(x86::eax), 0x80000001u);
        ASSERT_EQ(m.reg(Reg{ ZYDIS_REGISTER_EIP }), kCode32 + 2);
    }

    TEST(Mode32Tests, loadFromMemory)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x8B, 0x03 });
        Machine32 m(code);
        const std::uint32_t value = 0xCAFEBABE;
        std::memcpy(stackAt(kStack32), &value, sizeof(value));
        m.setReg(x86::ebx, kStack32);

        ASSERT_EQ(m.ctx.step(m.tid), StatusCode::success);
        ASSERT_EQ(m.reg(x86::eax), value);
    }

    TEST(Mode32Tests, pushad)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x60 });
        Machine32 m(code);
        for (std::size_t i = 0; i < kPushAllOrder.size(); ++i)
        {
            if (kPushAllOrder[i] != x86::esp)
            {
                m.setReg(kPushAllOrder[i], 0x11111111u * static_cast<std::uint32_t>(i + 1));
            }
        }

        ASSERT_EQ(m.ctx.step(m.tid), StatusCode::success);
        ASSERT_EQ(m.reg(x86::esp), kStack32 - 32);
        ASSERT_EQ(m.reg(Reg{ ZYDIS_REGISTER_EIP }), kCode32 + 1);

        for (std::size_t i = 0; i < kPushAllOrder.size(); ++i)
        {
            std::uint32_t pushed{};
            std::memcpy(&pushed, stackAt(kStack32 - 32 + static_cast<std::uint32_t>(7 - i) * 4), sizeof(pushed));
            const auto expected = kPushAllOrder[i] == x86::esp ? kStack32 : 0x11111111u * static_cast<std::uint32_t>(i + 1);
            ASSERT_EQ(pushed, expected);
        }
    }

    TEST(Mode32Tests, popad)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x61 });
        Machine32 m(code);
        for (std::size_t i = 0; i < kPushAllOrder.size(); ++i)
        {
            const auto value = 0x10101010u * static_cast<std::uint32_t>(i + 1);
            std::memcpy(stackAt(kStack32 + static_cast<std::uint32_t>(7 - i) * 4), &value, sizeof(value));
        }

        ASSERT_EQ(m.ctx.step(m.tid), StatusCode::success);
        ASSERT_EQ(m.reg(x86::esp), kStack32 + 32);

        for (std::size_t i = 0; i < kPushAllOrder.size(); ++i)
        {
            if (kPushAllOrder[i] != x86::esp)
            {
                ASSERT_EQ(m.reg(kPushAllOrder[i]), 0x10101010u * static_cast<std::uint32_t>(i + 1));
            }
        }
    }

    TEST(Mode32Tests, pushaWordSlots)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x66, 0x60 });
        Machine32 m(code);
        m.setReg(x86::eax, 0xAAAA1234);
        m.setReg(x86::edi, 0xBBBB5678);

        ASSERT_EQ(m.ctx.step(m.tid), StatusCode::success);
        ASSERT_EQ(m.reg(x86::esp), kStack32 - 16);

        std::uint16_t ax{}, di{}, sp{};
        std::memcpy(&di, stackAt(kStack32 - 16), sizeof(di));
        std::memcpy(&sp, stackAt(kStack32 - 16 + 6), sizeof(sp));
        std::memcpy(&ax, stackAt(kStack32 - 16 + 14), sizeof(ax));
        ASSERT_EQ(ax, std::uint16_t{ 0x1234 });
        ASSERT_EQ(di, std::uint16_t{ 0x5678 });
        ASSERT_EQ(sp, static_cast<std::uint16_t>(kStack32));
    }

    TEST(Mode32Tests, popaKeepsUpperHalves)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x66, 0x61 });
        Machine32 m(code);
        m.setReg(x86::eax, 0xAAAA0000);
        const std::uint16_t ax = 0x4321;
        std::memcpy(stackAt(kStack32 + 14), &ax, sizeof(ax));

        ASSERT_EQ(m.ctx.step(m.tid), StatusCode::success);
        ASSERT_EQ(m.reg(x86::eax), 0xAAAA4321u);
        ASSERT_EQ(m.reg(x86::esp), kStack32 + 16);
    }

    TEST(Mode32Tests, callRet)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0xE8, 0x05, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3 });
        Machine32 m(code);

        ASSERT_EQ(m.ctx.step(m.tid), StatusCode::success);
        ASSERT_EQ(m.reg(Reg{ ZYDIS_REGISTER_EIP }), kCode32 + 10);
        ASSERT_EQ(m.reg(x86::esp), kStack32 - 4);
        std::uint32_t returnAddress{};
        std::memcpy(&returnAddress, stackAt(kStack32 - 4), sizeof(returnAddress));
        ASSERT_EQ(returnAddress, kCode32 + 5);

        ASSERT_EQ(m.ctx.step(m.tid), StatusCode::success);
        ASSERT_EQ(m.reg(Reg{ ZYDIS_REGISTER_EIP }), kCode32 + 5);
        ASSERT_EQ(m.reg(x86::esp), kStack32);
    }

    TEST(Mode32Tests, callRegister)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0xFF, 0xD0 });
        Machine32 m(code);
        m.setReg(x86::eax, kCode32 + 0x20);

        ASSERT_EQ(m.ctx.step(m.tid), StatusCode::success);
        ASSERT_EQ(m.reg(Reg{ ZYDIS_REGISTER_EIP }), kCode32 + 0x20);
        ASSERT_EQ(m.reg(x86::esp), kStack32 - 4);
    }

    TEST(Mode32Tests, jmpRegister)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0xFF, 0xE0 });
        Machine32 m(code);
        m.setReg(x86::eax, kCode32 + 0x30);

        ASSERT_EQ(m.ctx.step(m.tid), StatusCode::success);
        ASSERT_EQ(m.reg(Reg{ ZYDIS_REGISTER_EIP }), kCode32 + 0x30);
        ASSERT_EQ(m.reg(x86::esp), kStack32);
    }

    TEST(Mode32Tests, pushPop)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x50, 0x5B });
        Machine32 m(code);
        m.setReg(x86::eax, 0x12345678);

        ASSERT_EQ(m.ctx.step(m.tid), StatusCode::success);
        ASSERT_EQ(m.reg(x86::esp), kStack32 - 4);

        ASSERT_EQ(m.ctx.step(m.tid), StatusCode::success);
        ASSERT_EQ(m.reg(x86::ebx), 0x12345678u);
        ASSERT_EQ(m.reg(x86::esp), kStack32);
    }

    TEST(Mode32Tests, enterLeave)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0xC8, 0x10, 0x00, 0x00, 0xC9 });
        Machine32 m(code);
        m.setReg(x86::ebp, 0xBADF00D);

        ASSERT_EQ(m.ctx.step(m.tid), StatusCode::success);
        ASSERT_EQ(m.reg(x86::ebp), kStack32 - 4);
        ASSERT_EQ(m.reg(x86::esp), kStack32 - 4 - 16);

        ASSERT_EQ(m.ctx.step(m.tid), StatusCode::success);
        ASSERT_EQ(m.reg(x86::ebp), 0xBADF00Du);
        ASSERT_EQ(m.reg(x86::esp), kStack32);
    }

    TEST(Mode32Tests, repMovsd)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0xF3, 0xA5 });
        Machine32 m(code);
        const std::array<std::uint32_t, 2> source = { 0x11223344, 0x55667788 };
        std::memcpy(stackAt(kStack32), source.data(), sizeof(source));
        m.setReg(x86::esi, kStack32);
        m.setReg(x86::edi, kStack32 + 0x40);
        m.setReg(x86::ecx, 2);

        ASSERT_EQ(m.ctx.step(m.tid), StatusCode::success);
        ASSERT_EQ(m.reg(x86::ecx), 0u);
        ASSERT_EQ(m.reg(x86::esi), kStack32 + 8);
        ASSERT_EQ(m.reg(x86::edi), kStack32 + 0x48);
        ASSERT_EQ(std::memcmp(stackAt(kStack32 + 0x40), source.data(), sizeof(source)), 0);
    }

    TEST(Mode32Tests, fsBaseRead)
    {
        constexpr auto code = std::to_array<std::uint8_t>({ 0x64, 0xA1, 0x18, 0x00, 0x00, 0x00 });
        Machine32 m(code);
        const std::uint32_t value = 0x7EFDD000;
        std::memcpy(stackAt(kStack32 + 0x18), &value, sizeof(value));
        ASSERT_EQ(m.ctx.setSegmentBase(m.tid, x86::fs, kStack32), StatusCode::success);

        ASSERT_EQ(m.ctx.step(m.tid), StatusCode::success);
        ASSERT_EQ(m.reg(x86::eax), value);
    }

} // namespace zyemu::tests
