cmake_minimum_required(VERSION 3.25)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_BINARY_DIR)
	message(FATAL_ERROR "In-tree builds are not supported. Run CMake from a separate directory: cmake -B build")
endif()

# Enable folder support
set_property(GLOBAL PROPERTY USE_FOLDERS ON)

project(zyemu)

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
	message(FATAL_ERROR "zyemu requires a 64-bit x86-64 target.")
endif()

option(ZYEMU_BUILD_TESTS "Build the zyemu tests" ${PROJECT_IS_TOP_LEVEL})
option(ZYEMU_BUILD_BENCHMARKS "Build the zyemu benchmarks" ${PROJECT_IS_TOP_LEVEL})
option(ZYEMU_BUILD_EXAMPLES "Build the zyemu examples" ${PROJECT_IS_TOP_LEVEL})

# Subdirectory: thirdparty
set(CMAKE_FOLDER thirdparty)
add_subdirectory(thirdparty)
unset(CMAKE_FOLDER)

# Target: zyemu
set(zyemu_SOURCES
	"include/zyemu/platform.hpp"
	"include/zyemu/registers.hpp"
	"include/zyemu/types.hpp"
	"include/zyemu/zyemu.hpp"
	"src/zyemu/assembler.cpp"
	"src/zyemu/assembler.hpp"
	"src/zyemu/assembler.types.hpp"
	"src/zyemu/codecache.cpp"
	"src/zyemu/codecache.hpp"
	"src/zyemu/codegen.cpp"
	"src/zyemu/codegen.data.hpp"
	"src/zyemu/codegen.handlers.cpp"
	"src/zyemu/codegen.hpp"
	"src/zyemu/codegen.optimizer.cpp"
	"src/zyemu/context.cpp"
	"src/zyemu/cpu.memory.cpp"
	"src/zyemu/cpu.memory.hpp"
	"src/zyemu/cpu.models.cpp"
	"src/zyemu/cpu.models.cpuid.cpp"
	"src/zyemu/cpu.models.hpp"
	"src/zyemu/cpu.software.cpp"
	"src/zyemu/cpu.software.hpp"
	"src/zyemu/hashmap.hpp"
	"src/zyemu/internal.hpp"
	"src/zyemu/platform.cpp"
	"src/zyemu/thread.cpp"
	"src/zyemu/thread.hpp"
)

add_library(zyemu STATIC)

target_sources(zyemu PRIVATE ${zyemu_SOURCES})
source_group(TREE ${CMAKE_CURRENT_SOURCE_DIR} FILES ${zyemu_SOURCES})

add_library(zyemu::zyemu ALIAS zyemu)
target_compile_features(zyemu PUBLIC
	cxx_std_23
)

if(MSVC) # msvc
	target_compile_options(zyemu PRIVATE
		"/MP"
		"$<$<CONFIG:Release>:/Oi>"
	)
endif()

target_include_directories(zyemu PUBLIC
	include
)

target_include_directories(zyemu PRIVATE
	"include/zyemu"
)

target_link_libraries(zyemu PUBLIC
	Zydis
	sfl::sfl
)

target_link_options(zyemu PRIVATE
	"$<$<CONFIG:Release>:/DEBUG>"
)

if(ZYEMU_BUILD_TESTS)
	# Target: zyemu-tests
	set(zyemu-tests_SOURCES
		"src/tests/testing.hpp"
		"src/tests/main.cpp"
		"src/tests/testdata.cpp"
		"src/tests/testdata.hpp"
		"src/tests/tests/emulation.controlflow.cpp"
		"src/tests/tests/emulation.flags.cpp"
		"src/tests/tests/emulation.memory.cpp"
		"src/tests/tests/emulation.mode32.cpp"
		"src/tests/tests/emulation.riprel.cpp"
		"src/tests/tests/emulation.singlestep.cpp"
		"src/tests/tests/memory.hpp"
		"src/tests/tests/memory.pages.cpp"
		"src/tests/tests/registers.cpp"
	)

	add_executable(zyemu-tests)

	target_sources(zyemu-tests PRIVATE ${zyemu-tests_SOURCES})
	source_group(TREE ${CMAKE_CURRENT_SOURCE_DIR} FILES ${zyemu-tests_SOURCES})

	target_compile_features(zyemu-tests PRIVATE
		cxx_std_23
	)

	if(MSVC) # msvc
		target_compile_options(zyemu-tests PRIVATE
			"/MP"
			"$<$<CONFIG:Release>:/Oi>"
		)
	endif()

	target_include_directories(zyemu-tests PRIVATE
		"src/tests"
		"src/zyemu"
	)

	target_link_libraries(zyemu-tests PRIVATE
		zyemu::zyemu
	)

	target_link_options(zyemu-tests PRIVATE
		"$<$<CONFIG:Release>:/DEBUG>"
	)

	enable_testing()

	set(ZYEMU_TESTS_LIST_FILE "${CMAKE_CURRENT_BINARY_DIR}/zyemu-tests_tests-$<CONFIG>.cmake")
	set(ZYEMU_TESTS_INCLUDE_FILE "${CMAKE_CURRENT_BINARY_DIR}/zyemu-tests_include.cmake")

	add_custom_command(TARGET zyemu-tests POST_BUILD
		COMMAND "${CMAKE_COMMAND}"
			-D "TEST_EXECUTABLE=$<TARGET_FILE:zyemu-tests>"
			-D "TEST_FILE=${ZYEMU_TESTS_LIST_FILE}"
			-P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ZyemuDiscoverTests.cmake"
		VERBATIM
	)

	file(WRITE "${ZYEMU_TESTS_INCLUDE_FILE}"
		"if(EXISTS \"${CMAKE_CURRENT_BINARY_DIR}/zyemu-tests_tests-\${CTEST_CONFIGURATION_TYPE}.cmake\")\n"
		"\tinclude(\"${CMAKE_CURRENT_BINARY_DIR}/zyemu-tests_tests-\${CTEST_CONFIGURATION_TYPE}.cmake\")\n"
		"else()\n"
		"\tadd_test(zyemu-tests_NOT_BUILT zyemu-tests_NOT_BUILT)\n"
		"endif()\n"
	)

	set_property(DIRECTORY APPEND PROPERTY TEST_INCLUDE_FILES "${ZYEMU_TESTS_INCLUDE_FILE}")
endif()

if(ZYEMU_BUILD_BENCHMARKS)
	set(zyemu-benchmarks_SOURCES
		"src/benchmarks/bench.hpp"
		"src/benchmarks/benchmark.hpp"
		"src/benchmarks/codegen.cpp"
		"src/benchmarks/main.cpp"
		"src/benchmarks/memory.cpp"
		"src/benchmarks/parts.cpp"
		"src/benchmarks/stepping.cpp"
	)

	add_executable(zyemu-benchmarks)

	target_sources(zyemu-benchmarks PRIVATE ${zyemu-benchmarks_SOURCES})
	source_group(TREE ${CMAKE_CURRENT_SOURCE_DIR} FILES ${zyemu-benchmarks_SOURCES})

	target_compile_features(zyemu-benchmarks PRIVATE
		cxx_std_23
	)

	if(MSVC)
		target_compile_options(zyemu-benchmarks PRIVATE
			"/MP"
			"$<$<CONFIG:Release>:/Oi>"
		)
	endif()

	target_include_directories(zyemu-benchmarks PRIVATE
		"src/zyemu"
		"include/zyemu"
	)

	target_link_libraries(zyemu-benchmarks PRIVATE
		zyemu::zyemu
	)

	target_link_options(zyemu-benchmarks PRIVATE
		"$<$<CONFIG:Release>:/DEBUG>"
	)
endif()

if(ZYEMU_BUILD_EXAMPLES)
	add_subdirectory(examples)
endif()