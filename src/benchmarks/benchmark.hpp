#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <format>
#include <functional>
#include <initializer_list>
#include <print>
#include <string>
#include <string_view>
#include <vector>

#ifdef _MSC_VER
#    include <intrin.h>
#endif

namespace zyemu::benchmarks
{
    class State
    {
        using Clock = std::chrono::steady_clock;

        std::uint64_t remaining{};
        std::uint64_t iterationCount{};
        std::int64_t argument{};
        bool started{};
        Clock::time_point startTime{};
        Clock::time_point endTime{};
        std::string errorMessage;

    public:
        State(std::uint64_t iterations, std::int64_t arg)
            : remaining(iterations)
            , iterationCount(iterations)
            , argument(arg)
        {
        }

        bool keepRunning()
        {
            if (!started)
            {
                started = true;
                startTime = Clock::now();
            }
            if (remaining == 0)
            {
                endTime = Clock::now();
                return false;
            }
            --remaining;
            return true;
        }

        void skipWithError(std::string_view message)
        {
            errorMessage = message;
            remaining = 0;
        }

        std::int64_t arg() const
        {
            return argument;
        }

        std::uint64_t iterations() const
        {
            return iterationCount;
        }

        const std::string& error() const
        {
            return errorMessage;
        }

        double elapsedSeconds() const
        {
            return std::chrono::duration<double>(endTime - startTime).count();
        }
    };

    template<typename T> inline void doNotOptimize(const T& value)
    {
#ifdef _MSC_VER
        static const volatile void* sink;
        sink = &value;
        _ReadWriteBarrier();
#else
        asm volatile("" : : "r,m"(value) : "memory");
#endif
    }

    inline void clobberMemory()
    {
#ifdef _MSC_VER
        _ReadWriteBarrier();
#else
        asm volatile("" : : : "memory");
#endif
    }

    struct BenchmarkEntry
    {
        std::string name;
        std::function<void(State&)> func;
        std::int64_t arg{};
    };

    inline std::vector<BenchmarkEntry>& registry()
    {
        static std::vector<BenchmarkEntry> entries;
        return entries;
    }

    inline bool registerBenchmark(std::string name, void (*func)(State&))
    {
        registry().push_back({ std::move(name), func, 0 });
        return true;
    }

    inline bool registerBenchmarkArgs(std::string name, void (*func)(State&), std::initializer_list<std::int64_t> args)
    {
        for (const auto arg : args)
        {
            registry().push_back({ std::format("{}/{}", name, arg), func, arg });
        }
        return true;
    }

    inline bool matchesFilter(std::string_view name, std::string_view filter)
    {
        if (filter.empty())
        {
            return true;
        }

        while (true)
        {
            const auto pos = filter.find('|');
            const auto pattern = filter.substr(0, pos);
            if (!pattern.empty() && name.find(pattern) != std::string_view::npos)
            {
                return true;
            }
            if (pos == std::string_view::npos)
            {
                return false;
            }
            filter.remove_prefix(pos + 1);
        }
    }

    inline std::string formatRate(double perSecond)
    {
        if (perSecond >= 1e9)
            return std::format("{:.2f} G/s", perSecond / 1e9);
        if (perSecond >= 1e6)
            return std::format("{:.2f} M/s", perSecond / 1e6);
        if (perSecond >= 1e3)
            return std::format("{:.2f} k/s", perSecond / 1e3);
        return std::format("{:.2f} /s", perSecond);
    }

    inline int runBenchmarks(int argc, char** argv)
    {
        std::string_view filter;
        double minTime = 0.5;

        for (int i = 1; i < argc; ++i)
        {
            const std::string_view arg = argv[i];
            if (arg.starts_with("--filter="))
            {
                filter = arg.substr(9);
            }
            else if (arg.starts_with("--min-time="))
            {
                minTime = std::stod(std::string(arg.substr(11)));
            }
        }

        std::size_t nameWidth = 0;
        for (const auto& entry : registry())
        {
            if (matchesFilter(entry.name, filter))
            {
                nameWidth = std::max(nameWidth, entry.name.size());
            }
        }

        int result = 0;
        for (const auto& entry : registry())
        {
            if (!matchesFilter(entry.name, filter))
            {
                continue;
            }

            std::uint64_t iterations = 1;
            while (true)
            {
                State state(iterations, entry.arg);
                entry.func(state);

                if (!state.error().empty())
                {
                    std::println("{:<{}}  ERROR {}", entry.name, nameWidth, state.error());
                    result = 1;
                    break;
                }

                const double elapsed = state.elapsedSeconds();
                if (elapsed >= minTime)
                {
                    const double nsPerOp = elapsed * 1e9 / static_cast<double>(iterations);
                    const double perSecond = static_cast<double>(iterations) / elapsed;
                    std::println(
                        "{:<{}}  {:>10.2f} ns  {:>12}  {:>12} iterations", entry.name, nameWidth, nsPerOp,
                        formatRate(perSecond), iterations);
                    break;
                }

                const double scale = elapsed > 0.0 ? (minTime * 1.2) / elapsed : 10.0;
                iterations = static_cast<std::uint64_t>(static_cast<double>(iterations) * std::clamp(scale, 2.0, 10.0));
            }
        }

        return result;
    }

} // namespace zyemu::benchmarks

#define BENCHMARK(fn) static const bool fn##_registered = ::zyemu::benchmarks::registerBenchmark(#fn, fn)

#define BENCHMARK_ARGS(fn, ...)                                                                                                \
    static const bool fn##_registered = ::zyemu::benchmarks::registerBenchmarkArgs(#fn, fn, { __VA_ARGS__ })
