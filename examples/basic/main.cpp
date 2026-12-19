#include <Zydis/Zydis.h>
#include <array>
#include <cstdint>
#include <format>
#include <iostream>
#include <zyemu/zyemu.hpp>

namespace
{
    constexpr std::uint64_t kCodeBase = 0x0000000140001000;
    constexpr std::uint64_t kStackBase = 0x00007FF000000000;
    constexpr std::size_t kStackSize = 0x10000;

    constexpr auto kCode = std::to_array<std::uint8_t>({
        0xB8, 0x0A, 0x00, 0x00, 0x00, // mov eax, 0x0A
        0xB9, 0x20, 0x00, 0x00, 0x00, // mov ecx, 0x20
        0x01, 0xC8,                   // add eax, ecx
        0x50,                         // push rax
        0x5B,                         // pop rbx
        0x48, 0x6B, 0xDB, 0x03,       // imul rbx, rbx, 0x03
        0x48, 0x8D, 0x0C, 0x18,       // lea rcx, ds:[rax+rbx*1]
    });

    std::string disassemble(zyemu::Context& ctx, std::uint64_t address)
    {
        std::array<std::uint8_t, 15> bytes{};
        ctx.readMem(address, bytes);

        ZydisDisassembledInstruction instr{};
        if (!ZYAN_SUCCESS(ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64, address, bytes.data(), bytes.size(), &instr)))
        {
            return "??";
        }
        return instr.text;
    }

    std::uint64_t readReg(zyemu::Context& ctx, zyemu::ThreadId tid, zyemu::Reg reg)
    {
        std::uint64_t value{};
        ctx.getRegValue(tid, reg, value);
        return value;
    }
} // namespace

int main()
{
    using namespace zyemu;

    Context ctx;
    ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);

    ctx.mapMemory(kCodeBase, 0x1000, MemoryProtection::read | MemoryProtection::execute);
    ctx.mapMemory(kStackBase, kStackSize, MemoryProtection::read | MemoryProtection::write);
    ctx.writeMem(kCodeBase, kCode);

    const auto tid = ctx.createThread();
    ctx.setRegValue(tid, x86::rip, kCodeBase);
    ctx.setRegValue(tid, x86::rsp, kStackBase + kStackSize - 0x100);

    const auto codeEnd = kCodeBase + kCode.size();
    while (true)
    {
        const auto rip = readReg(ctx, tid, x86::rip);
        if (rip >= codeEnd)
        {
            break;
        }

        std::cout << std::format("{:016X}  {}\n", rip, disassemble(ctx, rip));

        if (const auto status = ctx.step(tid); status != StatusCode::success)
        {
            std::cout << "step failed: " << status << "\n";
            return 1;
        }
    }

    std::cout << std::format(
        "\nrax = {}\nrbx = {}\nrcx = {}\nrsp = {:016X}\n", readReg(ctx, tid, x86::rax), readReg(ctx, tid, x86::rbx),
        readReg(ctx, tid, x86::rcx), readReg(ctx, tid, x86::rsp));

    return 0;
}
