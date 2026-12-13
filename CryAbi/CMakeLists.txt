add_library(CryAbi INTERFACE)
add_library(CryAbi::CryAbi ALIAS CryAbi)
target_include_directories(CryAbi INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(CryAbi INTERFACE cxx_std_17)
