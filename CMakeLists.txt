cmake_minimum_required(VERSION 3.25)

project(ClientOpcUa VERSION 1.0.0
    LANGUAGES C CXX        
)

# Set a default build type if none was specified
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  message(STATUS "Setting build type to 'Release' as default.")
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Choose the type of build." FORCE)
endif()

set(BUILD_OUT_NAME "client")

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED TRUE)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED TRUE)

# Find the package of open62541
find_package(open62541 CONFIG REQUIRED)

# Find the package for C++ wrapper of open62541
find_package(open62541pp CONFIG REQUIRED)

# Find the OpenSSL server
find_package(OpenSSL CONFIG REQUIRED)

# Add software for key parser
add_subdirectory(KeyCertParser)
add_subdirectory(mldsa)


add_executable(${BUILD_OUT_NAME} client_software.cpp)

target_link_libraries(${BUILD_OUT_NAME} PRIVATE open62541::open62541)
target_link_libraries(${BUILD_OUT_NAME} PRIVATE open62541pp::open62541pp)
target_link_libraries(${BUILD_OUT_NAME} PRIVATE OpenSSL::Crypto OpenSSL::SSL)
target_link_libraries(${BUILD_OUT_NAME} PRIVATE CertParser)
target_link_libraries(${BUILD_OUT_NAME} PRIVATE mldsa)

add_executable(test_mldsa test.cpp)
target_link_libraries(test_mldsa PRIVATE mldsa)

