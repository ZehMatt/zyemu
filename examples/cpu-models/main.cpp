#include <array>
#include <cstdint>
#include <cstring>
#include <format>
#include <iostream>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <zyemu/zyemu.hpp>

namespace
{
    constexpr std::uint64_t kCodeBase = 0x0000000140001000;

    constexpr std::uint32_t kStatusFlags = 0x8D5;

    struct ModelInfo
    {
        zyemu::CpuModel model;
        std::string_view name;
    };

    constexpr std::array<ModelInfo, 7> kModels = { {
        { zyemu::CpuModel::host, "host" },
        { zyemu::CpuModel::intelNehalem, "intelNehalem" },
        { zyemu::CpuModel::intelHaswell, "intelHaswell" },
        { zyemu::CpuModel::intelGracemont, "intelGracemont" },
        { zyemu::CpuModel::intelPantherLake, "intelPantherLake" },
        { zyemu::CpuModel::amdZen1, "amdZen1" },
        { zyemu::CpuModel::amdZen4, "amdZen4" },
    } };

    constexpr auto kCpuid = std::to_array<std::uint8_t>({ 0x0F, 0xA2 });                           // cpuid
    constexpr auto kMulEcx = std::to_array<std::uint8_t>({ 0xF7, 0xE1 });                          // mul ecx
    constexpr auto kBsfEaxEcx = std::to_array<std::uint8_t>({ 0x0F, 0xBC, 0xC1 });                 // bsf eax, ecx
    constexpr auto kAndnEaxEcxEdx = std::to_array<std::uint8_t>({ 0xC4, 0xE2, 0x70, 0xF2, 0xC2 }); // andn eax, ecx, edx

    std::string toString(zyemu::StatusCode status)
    {
        std::ostringstream ss;
        ss << status;
        return ss.str();
    }

    std::string flagsToString(std::uint32_t flags)
    {
        constexpr std::array<std::pair<std::uint32_t, char>, 6> kNames = { {
            { 0x001, 'C' },
            { 0x004, 'P' },
            { 0x010, 'A' },
            { 0x040, 'Z' },
            { 0x080, 'S' },
            { 0x800, 'O' },
        } };

        std::string text;
        for (const auto& [mask, name] : kNames)
        {
            text += (flags & mask) != 0 ? name : '-';
        }
        return text;
    }

    struct Machine
    {
        zyemu::Context ctx;
        zyemu::ThreadId tid{};

        explicit Machine(zyemu::CpuModel model)
        {
            ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
            ctx.setCpuModel(model);
            ctx.mapMemory(kCodeBase, 0x1000, zyemu::MemoryProtection::read | zyemu::MemoryProtection::execute);
            tid = ctx.createThread();
        }

        zyemu::StatusCode run(std::span<const std::uint8_t> code)
        {
            ctx.writeMem(kCodeBase, code);
            ctx.setRegValue(tid, zyemu::x86::rip, kCodeBase);
            return ctx.step(tid);
        }

        void set(zyemu::Reg reg, std::uint64_t value)
        {
            ctx.setRegValue(tid, reg, value);
        }

        std::uint32_t get32(zyemu::Reg reg)
        {
            std::uint64_t value{};
            ctx.getRegValue(tid, reg, value);
            return static_cast<std::uint32_t>(value);
        }

        void setFlags(std::uint32_t flags)
        {
            ctx.setRegValue(tid, zyemu::x86::eflags, flags);
        }

        std::uint32_t getFlags()
        {
            std::uint32_t flags{};
            ctx.getRegValue(tid, zyemu::x86::eflags, flags);
            return flags;
        }
    };

    std::string cpuidString(Machine& machine, std::uint32_t leaf, std::initializer_list<zyemu::Reg> regs)
    {
        machine.set(zyemu::x86::rax, leaf);
        machine.set(zyemu::x86::rcx, 0);
        if (machine.run(kCpuid) != zyemu::StatusCode::success)
        {
            return "?";
        }

        std::string text;
        for (const auto reg : regs)
        {
            const auto value = machine.get32(reg);
            text.append(reinterpret_cast<const char*>(&value), sizeof(value));
        }
        return text;
    }

    std::string brandString(Machine& machine)
    {
        using namespace zyemu;

        machine.set(x86::rax, 0x80000000);
        if (machine.run(kCpuid) != StatusCode::success || machine.get32(x86::rax) < 0x80000004)
        {
            return "";
        }

        std::string brand;
        for (std::uint32_t leaf = 0x80000002; leaf <= 0x80000004; ++leaf)
        {
            brand += cpuidString(machine, leaf, { x86::rax, x86::rbx, x86::rcx, x86::rdx });
        }

        brand.erase(brand.find_last_not_of(std::string_view(" \0", 2)) + 1);
        brand.erase(0, brand.find_first_not_of(' '));
        return brand;
    }
} // namespace

int main()
{
    using namespace zyemu;

    std::cout << std::format("input flags for mul/bsf: {}\n\n", flagsToString(kStatusFlags));
    std::cout << std::format(
        "{:<17} {:<13} {:<6} {:<6} {:<35} {}\n", "model", "vendor", "mul 0", "bsf 0", "andn (BMI1)", "brand");

    for (const auto& info : kModels)
    {
        Machine machine(info.model);

        const auto vendor = cpuidString(machine, 0, { x86::rbx, x86::rdx, x86::rcx });

        machine.set(x86::rax, 0);
        machine.set(x86::rcx, 0x1234);
        machine.setFlags(kStatusFlags);
        const auto mulStatus = machine.run(kMulEcx);
        const auto mulFlags = mulStatus == StatusCode::success ? flagsToString(machine.getFlags()) : toString(mulStatus);

        machine.set(x86::rax, 0x55);
        machine.set(x86::rcx, 0);
        machine.setFlags(kStatusFlags);
        const auto bsfStatus = machine.run(kBsfEaxEcx);
        const auto bsfFlags = bsfStatus == StatusCode::success ? flagsToString(machine.getFlags()) : toString(bsfStatus);

        const auto andnStatus = machine.run(kAndnEaxEcxEdx);

        std::cout << std::format(
            "{:<17} {:<13} {:<6} {:<6} {:<35} {}\n", info.name, vendor, mulFlags, bsfFlags, toString(andnStatus),
            brandString(machine));
    }

    return 0;
}
