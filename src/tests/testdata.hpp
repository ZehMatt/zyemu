#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <zyemu/types.hpp>

namespace zyemu::tests
{
    struct TestDataOptions
    {
        std::string cpuDirectory;
        CpuModel model{ CpuModel::host };
    };

    std::optional<CpuModel> getModelForCpuDirectory(std::string_view directory);

    int runTestData(const std::vector<std::string>& filters, const TestDataOptions& options = {});

    std::vector<std::string> listTestData();

} // namespace zyemu::tests
