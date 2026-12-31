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

} // namespace zyemu::tests
