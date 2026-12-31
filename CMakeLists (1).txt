add_library(payload SHARED dllmain.cpp)
target_link_libraries(payload PRIVATE minhook)
target_compile_definitions(payload PRIVATE UNICODE _UNICODE)
set_target_properties(payload PROPERTIES PREFIX "" RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
