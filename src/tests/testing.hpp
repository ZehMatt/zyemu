#pragma once

#include <cstddef>
#include <format>
#include <functional>
#include <ostream>
#include <print>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace zyemu::tests::testing
{
    struct TestCase
    {
        std::string name;
        std::function<void()> func;
    };

    inline std::vector<TestCase>& registry()
    {
        static std::vector<TestCase> tests;
        return tests;
    }

    inline std::string& currentFailure()
    {
        static std::string failure;
        return failure;
    }

    inline bool registerTest(std::string name, std::function<void()> func)
    {
        registry().push_back({ std::move(name), std::move(func) });
        return true;
    }

    template<typename T, typename TName>
    bool registerParamTests(std::string_view prefix, std::span<const T> params, void (*func)(const T&), TName nameFunc)
    {
        for (std::size_t i = 0; i < params.size(); ++i)
        {
            const T* param = &params[i];
            registerTest(std::format("{}/{}", prefix, nameFunc(*param, i)), [func, param]() { func(*param); });
        }
        return true;
    }

    template<typename T> std::string printValue(const T& value)
    {
        if constexpr (std::is_enum_v<T>)
            return std::to_string(std::to_underlying(value));
        else if constexpr (std::is_integral_v<T> && sizeof(T) == 1)
            return std::to_string(static_cast<int>(value));
        else if constexpr (requires(std::ostream& os) { os << value; })
        {
            std::ostringstream ss;
            ss << value;
            return ss.str();
        }
        else if constexpr (requires { value.value; })
            return printValue(value.value);
        else
            return "<unprintable>";
    }

    struct CheckResult
    {
        bool passed{};
        std::string message;
    };

    template<typename A, typename B>
    CheckResult checkEq(const A& a, const B& b, const char* exprA, const char* exprB, const char* file, int line)
    {
        if (a == b)
            return { true, {} };

        return { false,
                 std::format(
                     "{}({}): {} == {}\n    actual: {}\n  expected: {}", file, line, exprA, exprB, printValue(a),
                     printValue(b)) };
    }

    struct FailureMessage
    {
        std::string base;
        std::ostringstream extra;

        explicit FailureMessage(std::string msg)
            : base(std::move(msg))
        {
        }

        template<typename T> FailureMessage& operator<<(const T& value)
        {
            extra << value;
            return *this;
        }
    };

    struct FailureReporter
    {
        void operator&(const FailureMessage& msg) const
        {
            const auto extra = msg.extra.str();
            currentFailure() = extra.empty() ? msg.base : std::format("{}\n  {}", msg.base, extra);
        }
    };

    inline bool runSingle(const TestCase& test)
    {
        currentFailure().clear();
        test.func();
        if (!currentFailure().empty())
        {
            std::println("FAIL {}\n  {}", test.name, currentFailure());
            return false;
        }
        return true;
    }

    inline int runAllTests()
    {
        std::size_t failed{};
        for (const auto& test : registry())
        {
            if (!runSingle(test))
            {
                ++failed;
            }
        }

        std::println("Unit tests: {}/{} passed", registry().size() - failed, registry().size());

        return failed == 0 ? 0 : 1;
    }

    inline int runTest(std::string_view name)
    {
        for (const auto& test : registry())
        {
            if (test.name == name)
            {
                return runSingle(test) ? 0 : 1;
            }
        }

        std::println("Unknown test: {}", name);
        return 1;
    }

    inline std::vector<std::string> listTests()
    {
        std::vector<std::string> names;
        names.reserve(registry().size());
        for (const auto& test : registry())
        {
            names.push_back(test.name);
        }
        return names;
    }

} // namespace zyemu::tests::testing

#define ZYEMU_TEST_NAME_(suite, name) suite##_##name

#define TEST(suite, name)                                                                                                      \
    static void ZYEMU_TEST_NAME_(suite, name)();                                                                               \
    static const bool ZYEMU_TEST_NAME_(suite, name##_registered) = ::zyemu::tests::testing::registerTest(                      \
        #suite "." #name, &ZYEMU_TEST_NAME_(suite, name));                                                                     \
    static void ZYEMU_TEST_NAME_(suite, name)()

#define ASSERT_EQ(a, b)                                                                                                        \
    switch (0)                                                                                                                 \
    case 0:                                                                                                                    \
    default:                                                                                                                   \
        if (auto zyemuCheck = ::zyemu::tests::testing::checkEq((a), (b), #a, #b, __FILE__, __LINE__); zyemuCheck.passed)       \
            ;                                                                                                                  \
        else                                                                                                                   \
            return ::zyemu::tests::testing::FailureReporter{} & ::zyemu::tests::testing::FailureMessage(zyemuCheck.message)
