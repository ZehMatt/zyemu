set(ZYEMU_EXAMPLES
	basic
	memory-callbacks
	instruction-hooks
	cpu-models
)

foreach(example IN LISTS ZYEMU_EXAMPLES)
	set(target "zyemu-example-${example}")

	add_executable(${target} "${example}/main.cpp")

	target_compile_features(${target} PRIVATE
		cxx_std_23
	)

	if(MSVC)
		target_compile_options(${target} PRIVATE
			"/MP"
		)
	endif()

	target_link_libraries(${target} PRIVATE
		zyemu::zyemu
	)

	set_target_properties(${target} PROPERTIES
		FOLDER examples
	)
endforeach()
