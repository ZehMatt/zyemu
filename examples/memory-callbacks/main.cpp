#include <Zydis/Zydis.h>
#include <array>
#include <cstdint>
#include <cstring>
#include <format>
#include <iostream>
#include <zyemu/zyemu.hpp>

namespace
{
    constexpr std::uint64_t kCodeBase = 0x0000000140001000;
    constexpr std::uint64_t kStackBase = 0x00007FF000000000;

    constexpr auto kCode = std::to_array<std::uint8_t>({
        0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // mov rax, 0x1122334455667788
        0x48, 0x89, 0x44, 0x24, 0xF8,                               // mov qword ptr ss:[rsp-0x08], rax
        0x48, 0x8B, 0x5C, 0x24, 0xF8,                               // mov rbx, qword ptr ss:[rsp-0x08]
        0x48, 0x83, 0x6C, 0x24, 0xF8, 0x01,                         // sub qword ptr ss:[rsp-0x08], 0x01
        0x8B, 0x4C, 0x24, 0xF8,                                     // mov ecx, dword ptr ss:[rsp-0x08]
    });

    struct Region
    {
        std::uint64_t base{};
        std::array<std::byte, 0x1000> data{};
    };

    struct GuestMemory
    {
        Region code{ kCodeBase };
        Region stack{ kStackBase };

        bool isCode(std::uint64_t address) const
        {
            return address >= code.base && address < code.base + code.data.size();
        }

        std::byte* translate(std::uint64_t address, std::size_t length)
        {
            for (auto* region : { &code, &stack })
            {
                if (address >= region->base && address + length <= region->base + region->data.size())
                {
                    return region->data.data() + (address - region->base);
                }
            }
            return nullptr;
        }
    };

    zyemu::StatusCode ZYEMU_FASTCALL onRead(
        zyemu::Context& ctx, zyemu::ThreadId tid, std::uint64_t address, void* buffer, std::size_t length,
        zyemu::MemoryAccessType accessType, void* userData)
    {
        auto* memory = static_cast<GuestMemory*>(userData);
        auto* src = memory->translate(address, length);
        if (src == nullptr)
        {
            return zyemu::StatusCode::exceptionPageFault;
        }

        std::memcpy(buffer, src, length);
        if (tid != zyemu::ThreadId::invalid && !memory->isCode(address))
        {
            std::cout << std::format("    read  [{:016X}] {} bytes\n", address, length);
        }
        return zyemu::StatusCode::success;
    }

    zyemu::StatusCode ZYEMU_FASTCALL onWrite(
        zyemu::Context& ctx, zyemu::ThreadId tid, std::uint64_t address, const void* buffer, std::size_t length,
        zyemu::MemoryAccessType accessType, void* userData)
    {
        auto* memory = static_cast<GuestMemory*>(userData);
        auto* dst = memory->translate(address, length);
        if (dst == nullptr)
        {
            return zyemu::StatusCode::exceptionPageFault;
        }

        std::memcpy(dst, buffer, length);
        if (tid != zyemu::ThreadId::invalid)
        {
            std::cout << std::format("    write [{:016X}] {} bytes\n", address, length);
        }
        return zyemu::StatusCode::success;
    }

    std::string disassemble(GuestMemory& memory, std::uint64_t address)
    {
        const auto* bytes = memory.translate(address, 1);
        ZydisDisassembledInstruction instr{};
        if (bytes == nullptr || !ZYAN_SUCCESS(ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64, address, bytes, 15, &instr)))
        {
            return "??";
        }
        return instr.text;
    }
} // namespace

int main()
{
    using namespace zyemu;

    GuestMemory memory;
    std::memcpy(memory.code.data.data(), kCode.data(), kCode.size());

    Context ctx;
    ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
    ctx.setMemReadHandler(onRead, &memory);
    ctx.setMemWriteHandler(onWrite, &memory);

    const auto tid = ctx.createThread();
    ctx.setRegValue(tid, x86::rip, kCodeBase);
    ctx.setRegValue(tid, x86::rsp, kStackBase + 0x800);

    const auto codeEnd = kCodeBase + kCode.size();
    while (true)
    {
        std::uint64_t rip{};
        ctx.getRegValue(tid, x86::rip, rip);
        if (rip >= codeEnd)
        {
            break;
        }

        std::cout << std::format("{:016X}  {}\n", rip, disassemble(memory, rip));

        if (const auto status = ctx.step(tid); status != StatusCode::success)
        {
            std::cout << "step failed: " << status << "\n";
            return 1;
        }
    }

    std::uint64_t rbx{};
    std::uint64_t rcx{};
    ctx.getRegValue(tid, x86::rbx, rbx);
    ctx.getRegValue(tid, x86::rcx, rcx);

    std::uint64_t stackValue{};
    std::memcpy(&stackValue, memory.translate(kStackBase + 0x800 - 8, 8), sizeof(stackValue));

    std::cout << std::format("\nrbx = {:016X}\nrcx = {:016X}\nstack slot = {:016X}\n", rbx, rcx, stackValue);
    return 0;
}
