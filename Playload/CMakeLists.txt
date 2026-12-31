add_executable(injector main.cpp)
target_compile_definitions(injector PRIVATE UNICODE _UNICODE)
set_target_properties(injector PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
