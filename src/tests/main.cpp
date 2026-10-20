#include "testing.hpp"
#include "testdata.hpp"

#include <chrono>
#include <cstdlib>
#include <print>
#include <string>
#include <string_view>
#include <vector>

int main(int argc, char** argv)
{
    constexpr std::string_view kUnitPrefix = "unit/";
    constexpr std::string_view kTestDataPrefix = "testdata/";

    const std::vector<std::string> args(argv + 1, argv + argc);

    if (args.size() == 1 && args[0] == "--list")
    {
        for (const auto& name : zyemu::tests::testing::listTests())
        {
            std::println("{}{}", kUnitPrefix, name);
        }
        for (const auto& name : zyemu::tests::listTestData())
        {
            std::println("{}{}", kTestDataPrefix, name);
        }
        return 0;
    }

    if (args.size() == 2 && args[0] == "--run")
    {
        const std::string_view name = args[1];
        if (name.starts_with(kUnitPrefix))
        {
            return zyemu::tests::testing::runTest(name.substr(kUnitPrefix.size()));
        }
        if (name.starts_with(kTestDataPrefix))
        {
            return zyemu::tests::runTestData({ std::string(name.substr(kTestDataPrefix.size())) });
        }

        std::println("Unknown test: {}", name);
        return 1;
    }

    if (args.size() >= 2 && args[0] == "--cpu")
    {
        zyemu::tests::TestDataOptions options{};
        options.cpuDirectory = args[1];

        const auto model = zyemu::tests::getModelForCpuDirectory(options.cpuDirectory);
        if (!model)
        {
            std::println("No cpu model for: {}", options.cpuDirectory);
            return 1;
        }
        options.model = *model;

        return zyemu::tests::runTestData({ args.begin() + 2, args.end() }, options);
    }

    const auto unitTestResult = zyemu::tests::testing::runAllTests();
    const auto testDataResult = zyemu::tests::runTestData(args);

    return unitTestResult != 0 ? unitTestResult : testDataResult;
}
