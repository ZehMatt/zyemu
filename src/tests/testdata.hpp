#pragma once

#include <string>
#include <vector>

namespace zyemu::tests
{
    int runTestData(const std::vector<std::string>& filters);

    std::vector<std::string> listTestData();

}
