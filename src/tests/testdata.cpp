#include "testdata.hpp"

#include "cpu.models.hpp"

#include <Zydis/Zydis.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <mutex>
#include <optional>
#include <print>
#include <sfl/small_vector.hpp>
#include <string_view>
#include <thread>
#include <zyemu/zyemu.hpp>

namespace zyemu::tests
{
    namespace
    {
        constexpr std::string_view kTestDataRoot = "H:/TestData/x86-instruction-test-vectors/raw";
        constexpr std::string_view kDefaultCpuDirectory = "Intel_R_Core_TM_i7_8700K_CPU_3_70GHz_f6m158s10";

        constexpr std::array<std::string_view, 8> kExcludedTestData = {
            "rcpps", "rcpss", "rsqrtps", "rsqrtss", "vrcpps", "vrcpss", "vrsqrtps", "vrsqrtss",
        };

        bool isExcludedTestData(const std::filesystem::path& path)
        {
            return std::ranges::contains(kExcludedTestData, path.stem().string());
        }

        std::filesystem::path getTestDataRoot()
        {
            if (const char* root = std::getenv("ZYEMU_TESTDATA_DIR"); root != nullptr && *root != '\0')
            {
                return root;
            }
            return kTestDataRoot;
        }

        constexpr std::size_t kMaxReportedFailures = 10;

        constexpr std::uint64_t kMemoryBase = 0x0000000004000000;
        constexpr std::size_t kMemorySize = 0x1000;
        constexpr int kMemoryFill = 0xCC;
        constexpr std::size_t kScratchBegin = 0x380;
        constexpr std::size_t kScratchEnd = 0x580;
        constexpr std::uint32_t kHarnessFlagsMask = 0x200FD7;
        constexpr std::size_t kCpuidApicIdByte = 3;

        using RawData = sfl::small_vector<std::byte, 32>;
        using IndexList = sfl::small_vector<std::uint32_t, 8>;

        struct Location
        {
            ZydisRegister reg{};
            std::uint64_t address{};
        };

        using LocationList = sfl::small_vector<Location, 8>;

        struct Worker
        {
            std::array<std::byte, kMemorySize> memory{};
            zyemu::Context ctx{};
            ZydisDecoder decoder{};
            CpuModel model{ CpuModel::host };
        };

        struct FileResult
        {
            std::string name;
            std::size_t total{};
            std::size_t passed{};
            std::vector<std::string> failures;
            std::string error;
        };

        constexpr auto kStringToRegMap = []() {
            auto map = std::to_array<std::pair<std::string_view, ZydisRegister>>({
                { "rax", ZYDIS_REGISTER_RAX },
                { "rbx", ZYDIS_REGISTER_RBX },
                { "rcx", ZYDIS_REGISTER_RCX },
                { "rdx", ZYDIS_REGISTER_RDX },
                { "rsi", ZYDIS_REGISTER_RSI },
                { "rdi", ZYDIS_REGISTER_RDI },
                { "rbp", ZYDIS_REGISTER_RBP },
                { "rsp", ZYDIS_REGISTER_RSP },
                { "r8", ZYDIS_REGISTER_R8 },
                { "r9", ZYDIS_REGISTER_R9 },
                { "r10", ZYDIS_REGISTER_R10 },
                { "r11", ZYDIS_REGISTER_R11 },
                { "r12", ZYDIS_REGISTER_R12 },
                { "r13", ZYDIS_REGISTER_R13 },
                { "r14", ZYDIS_REGISTER_R14 },
                { "r15", ZYDIS_REGISTER_R15 },
                { "xmm0", ZYDIS_REGISTER_XMM0 },
                { "xmm1", ZYDIS_REGISTER_XMM1 },
                { "xmm2", ZYDIS_REGISTER_XMM2 },
                { "xmm3", ZYDIS_REGISTER_XMM3 },
                { "xmm4", ZYDIS_REGISTER_XMM4 },
                { "xmm5", ZYDIS_REGISTER_XMM5 },
                { "xmm6", ZYDIS_REGISTER_XMM6 },
                { "xmm7", ZYDIS_REGISTER_XMM7 },
                { "xmm8", ZYDIS_REGISTER_XMM8 },
                { "xmm9", ZYDIS_REGISTER_XMM9 },
                { "xmm10", ZYDIS_REGISTER_XMM10 },
                { "xmm11", ZYDIS_REGISTER_XMM11 },
                { "xmm12", ZYDIS_REGISTER_XMM12 },
                { "xmm13", ZYDIS_REGISTER_XMM13 },
                { "xmm14", ZYDIS_REGISTER_XMM14 },
                { "xmm15", ZYDIS_REGISTER_XMM15 },
                { "ymm0", ZYDIS_REGISTER_YMM0 },
                { "ymm1", ZYDIS_REGISTER_YMM1 },
                { "ymm2", ZYDIS_REGISTER_YMM2 },
                { "ymm3", ZYDIS_REGISTER_YMM3 },
                { "ymm4", ZYDIS_REGISTER_YMM4 },
                { "ymm5", ZYDIS_REGISTER_YMM5 },
                { "ymm6", ZYDIS_REGISTER_YMM6 },
                { "ymm7", ZYDIS_REGISTER_YMM7 },
                { "ymm8", ZYDIS_REGISTER_YMM8 },
                { "ymm9", ZYDIS_REGISTER_YMM9 },
                { "ymm10", ZYDIS_REGISTER_YMM10 },
                { "ymm11", ZYDIS_REGISTER_YMM11 },
                { "ymm12", ZYDIS_REGISTER_YMM12 },
                { "ymm13", ZYDIS_REGISTER_YMM13 },
                { "ymm14", ZYDIS_REGISTER_YMM14 },
                { "ymm15", ZYDIS_REGISTER_YMM15 },
                { "mm0", ZYDIS_REGISTER_MM0 },
                { "mm1", ZYDIS_REGISTER_MM1 },
                { "mm2", ZYDIS_REGISTER_MM2 },
                { "mm3", ZYDIS_REGISTER_MM3 },
                { "mm4", ZYDIS_REGISTER_MM4 },
                { "mm5", ZYDIS_REGISTER_MM5 },
                { "mm6", ZYDIS_REGISTER_MM6 },
                { "mm7", ZYDIS_REGISTER_MM7 },
                { "st0", ZYDIS_REGISTER_ST0 },
                { "st1", ZYDIS_REGISTER_ST1 },
                { "st2", ZYDIS_REGISTER_ST2 },
                { "st3", ZYDIS_REGISTER_ST3 },
                { "st4", ZYDIS_REGISTER_ST4 },
                { "st5", ZYDIS_REGISTER_ST5 },
                { "st6", ZYDIS_REGISTER_ST6 },
                { "st7", ZYDIS_REGISTER_ST7 },
                { "x87control", ZYDIS_REGISTER_X87CONTROL },
                { "x87status", ZYDIS_REGISTER_X87STATUS },
                { "flags", ZYDIS_REGISTER_EFLAGS },
                { "rip", ZYDIS_REGISTER_RIP },
                { "mxcsr", ZYDIS_REGISTER_MXCSR },
            });

            std::sort(map.begin(), map.end(), [](const auto& a, const auto& b) { return a.first < b.first; });

            return map;
        }();

        ZydisRegister parseReg(std::string_view regName)
        {
            auto it = std::lower_bound(
                kStringToRegMap.begin(), kStringToRegMap.end(), regName,
                [](const auto& p, std::string_view sv) { return p.first < sv; });
            if (it != kStringToRegMap.end() && it->first == regName)
            {
                return it->second;
            }
            return ZYDIS_REGISTER_NONE;
        }

        sfl::small_vector<std::string_view, 8> split(std::string_view haystack, char delim)
        {
            sfl::small_vector<std::string_view, 8> tokens{};
            if (haystack.empty())
                return tokens;

            std::size_t pos{};
            while ((pos = haystack.find(delim)) != std::string_view::npos)
            {
                tokens.push_back(haystack.substr(0, pos));
                haystack.remove_prefix(pos + 1);
            }
            tokens.push_back(haystack);
            return tokens;
        }

        template<typename T> std::optional<T> parseNumber(std::string_view str, int base)
        {
            T value{};
            auto [ptr, ec] = std::from_chars(str.data(), str.data() + str.size(), value, base);
            if (ec != std::errc{} || ptr != str.data() + str.size() || str.empty())
                return std::nullopt;
            return value;
        }

        std::optional<RawData> decodeHexData(std::string_view str)
        {
            if (!str.starts_with('#'))
                return std::nullopt;

            str.remove_prefix(1);

            if (str.size() % 2 != 0)
                return std::nullopt;

            RawData data(str.size() / 2);
            for (std::size_t i = 0; i < data.size(); ++i)
            {
                const auto byte = parseNumber<std::uint32_t>(str.substr(i * 2, 2), 16);
                if (!byte)
                    return std::nullopt;
                data[i] = static_cast<std::byte>(*byte);
            }

            return data;
        }

        std::string toHex(std::span<const std::byte> data)
        {
            std::string res;
            res.reserve(data.size() * 2);
            for (auto b : data)
            {
                std::format_to(std::back_inserter(res), "{:02X}", static_cast<std::uint32_t>(b));
            }
            return res;
        }

        struct LineReader
        {
            std::string_view data;
            std::size_t lineNumber{};

            std::optional<std::string_view> next()
            {
                if (data.empty())
                    return std::nullopt;

                const auto pos = data.find('\n');
                auto line = data.substr(0, pos);
                data.remove_prefix(pos == std::string_view::npos ? data.size() : pos + 1);
                if (line.ends_with('\r'))
                    line.remove_suffix(1);

                ++lineNumber;
                return line;
            }
        };

        bool parseIndexList(std::string_view str, std::size_t poolSize, IndexList& out)
        {
            out.clear();
            for (auto token : split(str, ','))
            {
                const auto idx = parseNumber<std::uint32_t>(token, 10);
                if (!idx || *idx >= poolSize)
                    return false;
                out.push_back(*idx);
            }
            return true;
        }

        bool parseLocations(std::string_view str, const std::vector<RawData>& pool, LocationList& out)
        {
            out.clear();
            for (auto token : split(str, ','))
            {
                Location loc{};
                if (token.starts_with('[') && token.ends_with(']'))
                {
                    const auto idx = parseNumber<std::uint32_t>(token.substr(1, token.size() - 2), 10);
                    if (!idx || *idx >= pool.size() || pool[*idx].size() != sizeof(std::uint64_t))
                        return false;
                    std::memcpy(&loc.address, pool[*idx].data(), sizeof(loc.address));
                }
                else
                {
                    loc.reg = parseReg(token);
                    if (loc.reg == ZYDIS_REGISTER_NONE)
                        return false;
                }
                out.push_back(loc);
            }
            return true;
        }

        std::string locationName(const Location& loc)
        {
            if (loc.reg == ZYDIS_REGISTER_NONE)
                return std::format("[0x{:X}]", loc.address);
            return ZydisRegisterGetString(loc.reg);
        }

        std::byte* memoryAt(Worker& worker, std::uint64_t address, std::size_t size)
        {
            if (address < kMemoryBase || address + size > kMemoryBase + kMemorySize)
                return nullptr;
            return worker.memory.data() + (address - kMemoryBase);
        }

        zyemu::StatusCode readHandler(
            zyemu::Context& ctx, zyemu::ThreadId tid, std::uint64_t readAddress, void* dst, std::size_t size,
            zyemu::MemoryAccessType accessType, void* userData)
        {
            auto* memory = static_cast<std::byte*>(userData);
            if (readAddress < kMemoryBase || readAddress + size > kMemoryBase + kMemorySize)
                return zyemu::StatusCode::invalidMemory;

            std::memcpy(dst, memory + (readAddress - kMemoryBase), size);
            return zyemu::StatusCode::success;
        }

        zyemu::StatusCode writeHandler(
            zyemu::Context& ctx, zyemu::ThreadId tid, std::uint64_t writeAddress, const void* src, std::size_t size,
            zyemu::MemoryAccessType accessType, void* userData)
        {
            auto* memory = static_cast<std::byte*>(userData);
            if (writeAddress < kMemoryBase || writeAddress + size > kMemoryBase + kMemorySize)
                return zyemu::StatusCode::invalidMemory;

            std::memcpy(memory + (writeAddress - kMemoryBase), src, size);
            return zyemu::StatusCode::success;
        }

        std::optional<zyemu::StatusCode> parseException(std::string_view str)
        {
            if (str == "INT_DIVIDE_ERROR")
                return zyemu::StatusCode::exceptionIntDivideError;
            else if (str == "INT_OVERFLOW")
                return zyemu::StatusCode::exceptionIntOverflow;
            else if (str == "GENERAL_PROTECTION")
                return zyemu::StatusCode::exceptionGeneralProtection;

            return std::nullopt;
        }

        struct Encoding
        {
            std::uint64_t rip{};
            RawData bytes;
            std::string_view asmText;
            LocationList inputs;
            LocationList outputs;
            std::uint32_t undefinedFlags{};
            std::uint32_t writtenFlags{};
            std::uint32_t modelFlags{};
            bool usesX87{};
            bool isCpuid{};
            bool modelRejects{};
        };

        bool isX87Location(const Location& loc)
        {
            return loc.reg == ZYDIS_REGISTER_X87CONTROL || loc.reg == ZYDIS_REGISTER_X87STATUS
                || ZydisRegisterGetClass(loc.reg) == ZYDIS_REGCLASS_X87;
        }

        std::optional<std::string> applyX87HarnessState(zyemu::Context& ctx, zyemu::ThreadId tid)
        {
            if (auto status = ctx.setRegValue(tid, ZYDIS_REGISTER_X87TAG, std::uint16_t{ 0 });
                status != zyemu::StatusCode::success)
                return std::format("set x87tag failed, status {}", static_cast<std::uint32_t>(status));

            std::uint16_t x87Status{};
            if (auto status = ctx.getRegValue(tid, ZYDIS_REGISTER_X87STATUS, x87Status); status != zyemu::StatusCode::success)
                return std::format("get x87status failed, status {}", static_cast<std::uint32_t>(status));

            x87Status &= ~std::uint16_t{ 0x3800 };

            if (auto status = ctx.setRegValue(tid, ZYDIS_REGISTER_X87STATUS, x87Status); status != zyemu::StatusCode::success)
                return std::format("set x87status failed, status {}", static_cast<std::uint32_t>(status));

            return std::nullopt;
        }

        std::optional<std::string> runRow(
            Worker& worker, zyemu::ThreadId tid, const Encoding& enc, const std::vector<RawData>& pool, const IndexList& inIdx,
            const IndexList& outIdx, std::optional<zyemu::StatusCode> expectedException)
        {
            auto& ctx = worker.ctx;

            if (auto status = ctx.setRegValue(tid, x86::rip, enc.rip); status != zyemu::StatusCode::success)
                return std::format("set rip failed, status {}", static_cast<std::uint32_t>(status));

            std::memset(worker.memory.data() + kScratchBegin, kMemoryFill, kScratchEnd - kScratchBegin);

            if (!expectedException)
            {
                for (std::size_t i = 0; i < enc.outputs.size(); ++i)
                {
                    const auto& loc = enc.outputs[i];
                    const auto size = pool[outIdx[i]].size();
                    if (loc.reg == ZYDIS_REGISTER_NONE)
                    {
                        auto* mem = memoryAt(worker, loc.address, size);
                        if (!mem)
                            return std::format("{} out of test memory", locationName(loc));
                        std::memset(mem, kMemoryFill, size);
                    }
                    else if (loc.reg == ZYDIS_REGISTER_X87CONTROL)
                    {
                        if (auto status = ctx.setRegValue(tid, ZYDIS_REGISTER_X87CONTROL, std::uint16_t{ 0x037F });
                            status != zyemu::StatusCode::success)
                            return std::format(
                                "reset {} failed, status {}", locationName(loc), static_cast<std::uint32_t>(status));
                    }
                    else if (loc.reg != ZYDIS_REGISTER_RIP)
                    {
                        RawData zeroData(size, std::byte{});
                        if (auto status = ctx.setRegData(tid, loc.reg, zeroData); status != zyemu::StatusCode::success)
                            return std::format(
                                "clear {} failed, status {}", locationName(loc), static_cast<std::uint32_t>(status));
                    }
                }
            }

            for (std::size_t i = 0; i < enc.inputs.size(); ++i)
            {
                const auto& loc = enc.inputs[i];
                const auto& value = pool[inIdx[i]];
                if (loc.reg == ZYDIS_REGISTER_NONE)
                {
                    auto* mem = memoryAt(worker, loc.address, value.size());
                    if (!mem)
                        return std::format("{} out of test memory", locationName(loc));
                    std::memcpy(mem, value.data(), value.size());
                }
                else
                {
                    if (auto status = ctx.setRegData(tid, loc.reg, value); status != zyemu::StatusCode::success)
                        return std::format("set {} failed, status {}", locationName(loc), static_cast<std::uint32_t>(status));
                }
            }

            if (enc.usesX87)
            {
                if (auto err = applyX87HarnessState(ctx, tid))
                    return err;
            }

            std::uint32_t inputFlags{};
            if (auto status = ctx.getRegValue(tid, ZYDIS_REGISTER_EFLAGS, inputFlags); status != zyemu::StatusCode::success)
                return std::format("get flags failed, status {}", static_cast<std::uint32_t>(status));

            inputFlags &= kHarnessFlagsMask;
            if (auto status = ctx.setRegValue(tid, ZYDIS_REGISTER_EFLAGS, inputFlags); status != zyemu::StatusCode::success)
                return std::format("set flags failed, status {}", static_cast<std::uint32_t>(status));

            std::uint64_t inputRax{};
            if (auto status = ctx.getRegValue(tid, x86::rax, inputRax); status != zyemu::StatusCode::success)
                return std::format("get rax failed, status {}", static_cast<std::uint32_t>(status));

            const auto status = ctx.step(tid);

            if (enc.modelRejects)
            {
                if (status != zyemu::StatusCode::exceptionInvalidOpcode)
                    return std::format(
                        "expected the cpu model to reject it, got status {}", static_cast<std::uint32_t>(status));
                return std::nullopt;
            }

            if (expectedException)
            {
                if (status != *expectedException)
                    return std::format(
                        "expected status {}, got {}", static_cast<std::uint32_t>(*expectedException),
                        static_cast<std::uint32_t>(status));
                return std::nullopt;
            }

            if (status != zyemu::StatusCode::success)
                return std::format("step failed, status {}", static_cast<std::uint32_t>(status));

            std::uint64_t rip{};
            if (auto res = ctx.getRegValue(tid, x86::rip, rip); res != zyemu::StatusCode::success)
                return std::format("get rip failed, status {}", static_cast<std::uint32_t>(res));

            const bool ripIsOutput = std::ranges::any_of(
                enc.outputs, [](const Location& loc) { return loc.reg == ZYDIS_REGISTER_RIP; });
            if (!ripIsOutput && rip != enc.rip + enc.bytes.size())
                return std::format("rip expected 0x{:X}, got 0x{:X}", enc.rip + enc.bytes.size(), rip);

            for (std::size_t i = 0; i < enc.outputs.size(); ++i)
            {
                const auto& loc = enc.outputs[i];
                const auto& expected = pool[outIdx[i]];

                if (loc.reg == ZYDIS_REGISTER_EFLAGS)
                {
                    std::uint32_t expectedFlags{};
                    std::memcpy(&expectedFlags, expected.data(), std::min(expected.size(), sizeof(expectedFlags)));

                    std::uint32_t actualFlags{};
                    if (auto res = ctx.getRegValue(tid, ZYDIS_REGISTER_EFLAGS, actualFlags); res != zyemu::StatusCode::success)
                        return std::format("get flags failed, status {}", static_cast<std::uint32_t>(res));

                    const auto writtenFlags = enc.writtenFlags | enc.modelFlags;
                    expectedFlags = (expectedFlags & writtenFlags) | (inputFlags & ~writtenFlags);

                    actualFlags &= ~(ZYDIS_CPUFLAG_IF | (1u << 1));
                    expectedFlags &= ~(ZYDIS_CPUFLAG_IF | (1u << 1));

                    const auto undefinedFlags = enc.undefinedFlags & ~enc.modelFlags;
                    actualFlags &= ~undefinedFlags;
                    expectedFlags &= ~undefinedFlags;

                    if (actualFlags != expectedFlags)
                        return std::format("flags expected 0x{:08X}, got 0x{:08X}", expectedFlags, actualFlags);
                }
                else if (loc.reg == ZYDIS_REGISTER_NONE)
                {
                    const auto* mem = memoryAt(worker, loc.address, expected.size());
                    if (!mem)
                        return std::format("{} out of test memory", locationName(loc));

                    if (std::memcmp(mem, expected.data(), expected.size()) != 0)
                        return std::format(
                            "{} expected {}, got {}", locationName(loc), toHex(expected),
                            toHex(std::span<const std::byte>(mem, expected.size())));
                }
                else
                {
                    RawData actual(expected.size());
                    if (auto res = ctx.getRegData(tid, loc.reg, actual); res != zyemu::StatusCode::success)
                        return std::format("get {} failed, status {}", locationName(loc), static_cast<std::uint32_t>(res));

                    if (enc.isCpuid && worker.model != CpuModel::host)
                    {
                        continue;
                    }

                    if (enc.isCpuid)
                    {
                        const auto leaf = static_cast<std::uint32_t>(inputRax);
                        std::size_t maskBegin = 0;
                        std::size_t maskEnd = 0;
                        if (leaf == 1 && loc.reg == ZYDIS_REGISTER_RBX)
                        {
                            maskBegin = kCpuidApicIdByte;
                            maskEnd = kCpuidApicIdByte + 1;
                        }
                        else if ((leaf == 0xB || leaf == 0x1F) && loc.reg == ZYDIS_REGISTER_RDX)
                        {
                            maskBegin = 0;
                            maskEnd = 4;
                        }

                        if (maskEnd != 0 && actual.size() >= maskEnd)
                        {
                            auto expectedMasked = expected;
                            for (auto i = maskBegin; i < maskEnd; ++i)
                            {
                                expectedMasked[i] = std::byte{};
                                actual[i] = std::byte{};
                            }
                            if (actual != expectedMasked)
                                return std::format("{} expected {}, got {}", locationName(loc), toHex(expected), toHex(actual));
                            continue;
                        }
                    }

                    if (actual != expected)
                        return std::format("{} expected {}, got {}", locationName(loc), toHex(expected), toHex(actual));
                }
            }

            return std::nullopt;
        }

        FileResult runFile(Worker& worker, const std::filesystem::path& path)
        {
            FileResult result{};
            result.name = path.stem().string();

            std::string content;
            {
                std::ifstream fs(path, std::ios::binary);
                if (!fs)
                {
                    result.error = "failed to open file";
                    return result;
                }
                std::error_code ec;
                content.resize(static_cast<std::size_t>(std::filesystem::file_size(path, ec)));
                fs.read(content.data(), static_cast<std::streamsize>(content.size()));
                if (ec || !fs)
                {
                    result.error = "failed to read file";
                    return result;
                }
            }

            LineReader reader{ content };

            const auto parseError = [&](std::string_view what) {
                result.error = std::format("line {}: {}", reader.lineNumber, what);
                return result;
            };

            if (reader.next() != std::optional<std::string_view>("cpu:") || !reader.next())
                return parseError("invalid cpu header");

            const auto dataLine = reader.next();
            if (!dataLine || !dataLine->starts_with("data:"))
                return parseError("invalid data header");

            const auto poolSize = parseNumber<std::uint32_t>(dataLine->substr(5), 10);
            if (!poolSize)
                return parseError("invalid data count");

            std::vector<RawData> pool;
            pool.reserve(*poolSize);
            for (std::uint32_t i = 0; i < *poolSize; ++i)
            {
                const auto line = reader.next();
                if (!line)
                    return parseError("unexpected end of data");

                auto value = decodeHexData(*line);
                if (!value)
                    return parseError("invalid data value");

                pool.push_back(std::move(*value));
            }

            worker.ctx.clearCodeCache(false);

            Encoding enc{};
            IndexList inIdx;
            IndexList outIdx;

            while (auto line = reader.next())
            {
                if (line->empty())
                    continue;

                if (!line->starts_with("instr:"))
                    return parseError("expected instr line");

                const auto segments = split(line->substr(6), ';');
                if (segments.size() != 6 || !segments[0].starts_with("0x") || !segments[4].starts_with("in=")
                    || !segments[5].starts_with("out="))
                    return parseError("invalid instr line");

                const auto rip = parseNumber<std::uint64_t>(segments[0].substr(2), 16);
                auto bytes = decodeHexData(segments[1]);
                const auto rowCount = parseNumber<std::uint32_t>(segments[3], 10);
                if (!rip || !bytes || bytes->empty() || bytes->size() > 15 || !rowCount)
                    return parseError("invalid instr line");

                enc.rip = *rip;
                enc.bytes = std::move(*bytes);
                enc.asmText = segments[2];

                if (!parseLocations(segments[4].substr(3), pool, enc.inputs)
                    || !parseLocations(segments[5].substr(4), pool, enc.outputs))
                    return parseError("invalid in/out keys");

                auto* instrMem = memoryAt(worker, enc.rip, enc.bytes.size());
                if (!instrMem)
                    return parseError("instruction address out of test memory");
                std::memcpy(instrMem, enc.bytes.data(), enc.bytes.size());

                enc.usesX87 = std::ranges::any_of(enc.inputs, isX87Location) || std::ranges::any_of(enc.outputs, isX87Location);

                enc.undefinedFlags = 0;
                enc.writtenFlags = 0;
                enc.modelFlags = 0;
                enc.isCpuid = false;
                enc.modelRejects = false;
                ZydisDecodedInstruction instruction{};
                ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
                bool decoded = ZYAN_SUCCESS(
                    ZydisDecoderDecodeFull(&worker.decoder, enc.bytes.data(), enc.bytes.size(), &instruction, operands));
                if (decoded)
                {
                    std::array<std::uint8_t, 15> legacyBytes{};
                    const auto legacyLength = models::getLegacyBitScanBytes(
                        worker.model, instruction,
                        { reinterpret_cast<const std::uint8_t*>(enc.bytes.data()), enc.bytes.size() }, legacyBytes);
                    if (legacyLength != 0)
                    {
                        decoded = ZYAN_SUCCESS(
                            ZydisDecoderDecodeFull(&worker.decoder, legacyBytes.data(), legacyLength, &instruction, operands));
                    }
                }

                if (decoded && worker.model != CpuModel::host)
                {
                    enc.modelRejects = !models::isSupported(worker.model, instruction);
                }

                if (decoded && instruction.cpu_flags != nullptr)
                {
                    enc.undefinedFlags = instruction.cpu_flags->undefined;
                    enc.writtenFlags = instruction.cpu_flags->modified | instruction.cpu_flags->set_0
                        | instruction.cpu_flags->set_1;
                    enc.isCpuid = instruction.mnemonic == ZYDIS_MNEMONIC_CPUID;

                    detail::FlagFixup fixup{};
                    if (worker.model != CpuModel::host && models::buildFlagFixup(worker.model, instruction, operands, fixup))
                    {
                        enc.modelFlags = models::getFixupFlagMask(fixup);
                    }
                }

                const auto tid = worker.ctx.createThread();

                std::optional<std::string> failure;
                for (std::uint32_t row = 0; row < *rowCount; ++row)
                {
                    const auto rowLine = reader.next();
                    if (!rowLine)
                        return parseError("unexpected end of rows");

                    const auto parts = split(*rowLine, '|');
                    if (parts.size() != 2 && !(parts.size() == 1 && rowLine->ends_with('|')))
                        return parseError("invalid row");

                    const auto outPart = parts.size() == 2 ? parts[1] : std::string_view{};

                    if (!parseIndexList(parts[0], pool.size(), inIdx) || inIdx.size() != enc.inputs.size())
                        return parseError("invalid row inputs");

                    std::optional<zyemu::StatusCode> expectedException;
                    if (outPart.starts_with('!'))
                    {
                        expectedException = parseException(outPart.substr(1));
                        if (!expectedException)
                            return parseError("unknown exception");
                        outIdx.clear();
                    }
                    else if (!parseIndexList(outPart, pool.size(), outIdx) || outIdx.size() != enc.outputs.size())
                    {
                        return parseError("invalid row outputs");
                    }

                    if (failure)
                        continue;

                    if (auto err = runRow(worker, tid, enc, pool, inIdx, outIdx, expectedException))
                    {
                        failure = std::format("{} [{}] row {}: {}", enc.asmText, toHex(enc.bytes), row, *err);
                    }
                }

                worker.ctx.destroyThread(tid);

                ++result.total;
                if (failure)
                {
                    if (result.failures.size() < kMaxReportedFailures)
                        result.failures.push_back(std::move(*failure));
                }
                else
                {
                    ++result.passed;
                }
            }

            return result;
        }

    } // namespace

    std::optional<CpuModel> getModelForCpuDirectory(std::string_view directory)
    {
        constexpr std::pair<std::string_view, CpuModel> kSignatures[] = {
            { "i9_13900KF_f6m183s", CpuModel::intelGracemont },
            { "_f6m26s", CpuModel::intelNehalem },
            { "_f6m60s", CpuModel::intelHaswell },
            { "_f6m79s", CpuModel::intelHaswell },
            { "_f6m94s", CpuModel::intelHaswell },
            { "_f6m126s", CpuModel::intelHaswell },
            { "_f6m140s", CpuModel::intelHaswell },
            { "_f6m143s", CpuModel::intelHaswell },
            { "_f6m158s", CpuModel::intelHaswell },
            { "_f6m183s", CpuModel::intelHaswell },
            { "_f6m186s", CpuModel::intelHaswell },
            { "_f6m191s", CpuModel::intelHaswell },
            { "_f6m204s", CpuModel::intelPantherLake },
            { "_f23m", CpuModel::amdZen1 },
            { "_f25m80s", CpuModel::amdZen1 },
            { "_f25m", CpuModel::amdZen4 },
            { "_f26m", CpuModel::amdZen4 },
        };

        for (const auto& [signature, model] : kSignatures)
        {
            if (directory.find(signature) != std::string_view::npos)
            {
                return model;
            }
        }
        return std::nullopt;
    }

    std::vector<std::string> listTestData()
    {
        std::vector<std::string> names;

        const auto directory = getTestDataRoot() / kDefaultCpuDirectory;

        std::error_code ec;
        for (const auto& entry : std::filesystem::directory_iterator(directory, ec))
        {
            if (!entry.is_regular_file() || entry.path().extension() != ".txt" || isExcludedTestData(entry.path()))
                continue;

            names.push_back(entry.path().stem().string());
        }

        std::ranges::sort(names);
        return names;
    }

    int runTestData(const std::vector<std::string>& filters, const TestDataOptions& options)
    {
        std::vector<std::filesystem::path> files;

        const auto cpuDirectory = options.cpuDirectory.empty() ? std::string(kDefaultCpuDirectory) : options.cpuDirectory;
        const auto directory = getTestDataRoot() / cpuDirectory;
        const auto directoryName = directory.string();
        const auto model = options.model != CpuModel::host ? options.model
                                                           : getModelForCpuDirectory(cpuDirectory).value_or(CpuModel::host);

        std::error_code ec;
        for (const auto& entry : std::filesystem::directory_iterator(directory, ec))
        {
            if (!entry.is_regular_file() || entry.path().extension() != ".txt" || isExcludedTestData(entry.path()))
                continue;

            if (!filters.empty() && std::ranges::find(filters, entry.path().stem().string()) == filters.end())
                continue;

            files.push_back(entry.path());
        }

        if (ec)
        {
            std::println(stderr, "Failed to open test data directory: {}", directoryName);
            return 1;
        }

        if (files.empty())
        {
            std::println(stderr, "No test data files found in: {}", directoryName);
            return 1;
        }

        std::ranges::sort(files, [](const auto& a, const auto& b) {
            std::error_code ec;
            return std::filesystem::file_size(a, ec) > std::filesystem::file_size(b, ec);
        });

        std::atomic<std::size_t> nextFile{};
        std::mutex printMutex;
        std::size_t totalEncodings{};
        std::size_t totalPassed{};
        std::size_t failedFiles{};

        const auto workerFunc = [&]() {
            Worker worker{};
            std::memset(worker.memory.data(), kMemoryFill, worker.memory.size());
            worker.ctx.setMode(ZYDIS_MACHINE_MODE_LONG_64);
            worker.ctx.setCpuModel(model);
            worker.model = model;
            worker.ctx.setMemReadHandler(readHandler, worker.memory.data());
            worker.ctx.setMemWriteHandler(writeHandler, worker.memory.data());
            ZydisDecoderInit(&worker.decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);

            while (true)
            {
                const auto idx = nextFile.fetch_add(1);
                if (idx >= files.size())
                    break;

                const auto result = runFile(worker, files[idx]);

                std::lock_guard lock(printMutex);

                totalEncodings += result.total;
                totalPassed += result.passed;

                if (!result.error.empty())
                {
                    ++failedFiles;
                    std::println("{}: ERROR {}", result.name, result.error);
                    continue;
                }

                if (result.passed != result.total)
                    ++failedFiles;

                std::println("{}: {}/{} passed", result.name, result.passed, result.total);
                for (const auto& failure : result.failures)
                {
                    std::println("  FAIL {}", failure);
                }
            }
        };

        const auto threadCount = std::clamp<std::size_t>(std::thread::hardware_concurrency(), 1, files.size());

        std::vector<std::thread> threads;
        threads.reserve(threadCount);
        for (std::size_t i = 0; i < threadCount; ++i)
        {
            threads.emplace_back(workerFunc);
        }
        for (auto& th : threads)
        {
            th.join();
        }

        std::println(
            "Test data: {}/{} encodings passed, {}/{} files failed", totalPassed, totalEncodings, failedFiles, files.size());

        return failedFiles == 0 ? 0 : 1;
    }

} // namespace zyemu::tests
