execute_process(
    COMMAND "${TEST_EXECUTABLE}" --list
    OUTPUT_VARIABLE output
    RESULT_VARIABLE result
)

if(NOT result EQUAL 0)
    message(FATAL_ERROR "Failed to list tests from ${TEST_EXECUTABLE} (exit code ${result})")
endif()

string(REPLACE "\r" "" output "${output}")
string(REPLACE "\n" ";" lines "${output}")

set(content "")
foreach(line IN LISTS lines)
    string(STRIP "${line}" name)
    if(name)
        string(APPEND content "add_test([==[${name}]==] \"${TEST_EXECUTABLE}\" --run [==[${name}]==])\n")
    endif()
endforeach()

file(WRITE "${TEST_FILE}" "${content}")
