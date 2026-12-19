#include <cstdint>
#include <cstring>
#include <format>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <zyemu/zyemu.hpp>

namespace
{
    constexpr std::uint64_t kCodeBase = 0x0000000140001000;

    constexpr std::uint64_t kSysWrite = 1;
    constexpr std::uint64_t kSysExit = 60;

    constexpr std::string_view kMessage = "Hello from the guest!\n";

    struct GuestOs
    {
        bool exited{};
        std::uint64_t exitCode{};
    };

    std::vector<std::uint8_t> buildProgram()
    {
        const auto messageLength = static_cast<std::uint8_t>(kMessage.size());

        std::vector<std::uint8_t> code = {
            0x48, 0x8D, 0x35, 0x00, 0x00, 0x00, 0x00, // lea rsi, ds:[rip+message]
            0xBF, 0x01, 0x00, 0x00, 0x00,             // mov edi, 0x01
            0xBA, 0x00, 0x00, 0x00, 0x00,             // mov edx, messageLength
            0xB8, 0x00, 0x00, 0x00, 0x00,             // mov eax, kSysWrite
            0x0F, 0x05,                               // syscall
            0xB8, 0x00, 0x00, 0x00, 0x00,             // mov eax, kSysExit
            0xBF, 0x2A, 0x00, 0x00, 0x00,             // mov edi, 0x2A
            0x0F, 0x05,                               // syscall
        };

        constexpr std::size_t kLeaLength = 7;
        const auto displacement = static_cast<std::int32_t>(code.size() - kLeaLength);
        std::memcpy(code.data() + 3, &displacement, sizeof(displacement));

        code[13] = messageLength;
        code[18] = static_cast<std::uint8_t>(kSysWrite);
        code[25] = static_cast<std::uint8_t>(kSysExit);

        code.insert(code.end(), kMessage.begin(), kMessage.end());
        return code;
    }

    std::uint64_t readReg(zyemu::Context& ctx, zyemu::ThreadId tid, zyemu::Reg reg)
    {
        std::uint64_t value{};
        ctx.getRegValue(tid, reg, value);
        return value;
    }

    zyemu::StatusCode ZYEMU_FASTCALL onSyscall(zyemu::Context& ctx, zyemu::ThreadId tid, std::uint64_t ip, void* userData)
    {
        using namespace zyemu;

        auto* os = static_cast<GuestOs*>(userData);
        const auto number = readReg(ctx, tid, x86::rax);

        std::cout << std::format("[syscall {} at {:016X}]\n", number, ip);

        std::uint64_t result{};
        switch (number)
        {
            case kSysWrite:
            {
                const auto buffer = readReg(ctx, tid, x86::rsi);
                const auto length = readReg(ctx, tid, x86::rdx);

                std::string text(length, '\0');
                if (auto status = ctx.readMem(
                        buffer, std::span<std::byte>(reinterpret_cast<std::byte*>(text.data()), text.size()));
                    status != StatusCode::success)
                {
                    return status;
                }

                std::cout << text;
                result = length;
                break;
            }
            case kSysExit:
                os->exited = true;
                os->exitCode = readReg(ctx, tid, x86::rdi);
                break;
            default:
                result = static_cast<std::uint64_t>(-38);
                break;
        }

        ctx.setRegValue(tid, x86::rax, result);
        ctx.setRegValue(tid, x86::rip, ip + 2);
        return StatusCode::success;
    }
} // namespace

int main()
{
    using namespace zyemu;

    const auto program = buildProgram();

    Context ctx;
    ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
    ctx.mapMemory(kCodeBase, 0x1000, MemoryProtection::read | MemoryProtection::execute);
    ctx.writeMem(kCodeBase, program);

    GuestOs os;
    ctx.setInstructionHook(ZYDIS_MNEMONIC_SYSCALL, onSyscall, &os);

    const auto tid = ctx.createThread();
    ctx.setRegValue(tid, x86::rip, kCodeBase);

    while (!os.exited)
    {
        if (const auto status = ctx.step(tid); status != StatusCode::success)
        {
            std::cout << "step failed: " << status << "\n";
            return 1;
        }
    }

    std::cout << std::format("guest exited with code {}\n", os.exitCode);
    return 0;
}
