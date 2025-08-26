# MLDSA Library CMakeLists.txt
# This file is designed to be included as a subdirectory in a parent project

# Create a static library that includes the FIPS202 implementation
add_library(mldsa STATIC
    ref/source/fips202.c
)

target_include_directories(mldsa PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/ref/include>
    $<INSTALL_INTERFACE:include>
)

# Set C and C++ standards
target_compile_features(mldsa PUBLIC c_std_17 cxx_std_20)

# Enable compile commands export
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)