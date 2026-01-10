include(FetchContent)

# Fix warnings about DOWNLOAD_EXTRACT_TIMESTAMP
if(POLICY CMP0135)
	cmake_policy(SET CMP0135 NEW)
endif()
message(STATUS "Fetching Zydis (f2ad85f92fc6645a642053882eaf0e95693977e9)...")
FetchContent_Declare(Zydis SYSTEM
	GIT_REPOSITORY
		"https://github.com/zyantific/zydis"
	GIT_TAG
		f2ad85f92fc6645a642053882eaf0e95693977e9
)
FetchContent_MakeAvailable(Zydis)

message(STATUS "Fetching sfl (1.10.1)...")
FetchContent_Declare(sfl
	GIT_REPOSITORY
		"https://github.com/slavenf/sfl-library.git"
	GIT_TAG
		1.10.1
)
FetchContent_MakeAvailable(sfl)
