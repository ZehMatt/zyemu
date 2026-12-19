include(FetchContent)

# Fix warnings about DOWNLOAD_EXTRACT_TIMESTAMP
if(POLICY CMP0135)
	cmake_policy(SET CMP0135 NEW)
endif()
message(STATUS "Fetching Zydis (4dccded0896c210b605fad30e14548870aa27ff3)...")
FetchContent_Declare(Zydis SYSTEM
	GIT_REPOSITORY
		"https://github.com/zyantific/zydis"
	GIT_TAG
		4dccded0896c210b605fad30e14548870aa27ff3
)
FetchContent_MakeAvailable(Zydis)

message(STATUS "Fetching sfl (2.2.1)...")
FetchContent_Declare(sfl
	GIT_REPOSITORY
		"https://github.com/slavenf/sfl-library.git"
	GIT_TAG
		2.2.1
)
FetchContent_MakeAvailable(sfl)
