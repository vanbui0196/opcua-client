cmake_minimum_required(VERSION 3.25)

project(ClientOpcUa VERSION 1.0.0
    LANGUAGES C CXX        
)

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


add_executable(evaluation test.cpp)
target_link_libraries(evaluation PRIVATE open62541::open62541)
target_link_libraries(evaluation PRIVATE open62541pp::open62541pp)
target_link_libraries(evaluation PRIVATE OpenSSL::Crypto OpenSSL::SSL)
target_link_libraries(evaluation PRIVATE CertParser)
target_link_libraries(evaluation PRIVATE mldsa_mode5)
