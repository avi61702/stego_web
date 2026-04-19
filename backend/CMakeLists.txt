cmake_minimum_required(VERSION 3.10)
project(Steganography CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Find required packages
find_package(OpenCV REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(CURL REQUIRED)
find_package(nlohmann_json REQUIRED)

# Find zstd
find_path(ZSTD_INCLUDE_DIR zstd.h)
find_library(ZSTD_LIBRARY NAMES zstd)

if(NOT ZSTD_INCLUDE_DIR OR NOT ZSTD_LIBRARY)
    find_package(PkgConfig QUIET)
    if(PKG_CONFIG_FOUND)
        pkg_check_modules(ZSTD_PKG zstd)
        if(ZSTD_PKG_FOUND)
            set(ZSTD_INCLUDE_DIR ${ZSTD_PKG_INCLUDEDIR})
            set(ZSTD_LIBRARY ${ZSTD_PKG_LIBRARIES})
        endif()
    endif()
endif()

if(NOT ZSTD_INCLUDE_DIR OR NOT ZSTD_LIBRARY)
    message(FATAL_ERROR "Could not find zstd")
endif()

# Executable – main.cpp is in the current directory, not src/
add_executable(steganography main.cpp)

target_link_libraries(steganography PRIVATE
    ${OpenCV_LIBS}
    OpenSSL::SSL
    OpenSSL::Crypto
    ${ZSTD_LIBRARY}
    ${CURL_LIBRARIES}
    nlohmann_json::nlohmann_json
)

target_include_directories(steganography PRIVATE
    ${OpenCV_INCLUDE_DIRS}
    ${OpenSSL_INCLUDE_DIR}
    ${ZSTD_INCLUDE_DIR}
    ${CURL_INCLUDE_DIRS}
)