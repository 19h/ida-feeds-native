cmake_minimum_required(VERSION 3.25)

if(CMAKE_HOST_APPLE AND NOT CMAKE_TOOLCHAIN_FILE AND NOT CMAKE_OSX_DEPLOYMENT_TARGET
        AND "$ENV{MACOSX_DEPLOYMENT_TARGET}" STREQUAL "")
    set(CMAKE_OSX_DEPLOYMENT_TARGET "12.0" CACHE STRING "Minimum macOS version" FORCE)
endif()

file(READ "${CMAKE_CURRENT_SOURCE_DIR}/ida-plugin.json" feeds_metadata)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ida-plugin.json)
string(JSON feeds_version GET "${feeds_metadata}" plugin version)
project(ida_feeds VERSION "${feeds_version}" LANGUAGES CXX)

option(IDA_FEEDS_HCLI_PACKAGE "Stage metadata for an HCLI release archive" OFF)

if(NOT APPLE AND NOT WIN32 AND NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "IDA Feeds supports macOS, Linux, and Windows.")
endif()
if(WIN32 AND NOT MSVC)
    message(FATAL_ERROR "Use MSVC or clang-cl on Windows to match the IDA SDK ABI.")
endif()

include(cmake/IdaDependencies.cmake)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
find_package(Threads REQUIRED)
include(CTest)

if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    set(feeds_warnings /W4 /utf-8)
else()
    set(feeds_warnings -Wall -Wextra -Wpedantic)
endif()

if(WIN32)
    set(feeds_platform_source src/process_windows.cpp)
else()
    set(feeds_platform_source src/process_posix.cpp)
endif()

add_library(feeds_core STATIC
    src/catalog.cpp
    src/catalog_model.cpp
    src/platform.cpp
    src/process.cpp
    ${feeds_platform_source}
    src/probe.cpp
    src/probe_coverage.cpp
    src/rust.cpp
)
target_link_libraries(feeds_core PUBLIC Threads::Threads ${CMAKE_DL_LIBS})
if(WIN32)
    target_compile_definitions(feeds_core PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
    target_link_libraries(feeds_core PRIVATE bcrypt)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    include(CheckCXXSymbolExists)
    check_cxx_symbol_exists(posix_spawn_file_actions_addclosefrom_np "spawn.h" FEEDS_HAVE_SPAWN_CLOSEFROM)
    if(FEEDS_HAVE_SPAWN_CLOSEFROM)
        target_compile_definitions(feeds_core PRIVATE FEEDS_HAVE_SPAWN_CLOSEFROM)
    endif()
endif()

add_library(feeds_sdk INTERFACE)
target_include_directories(feeds_sdk SYSTEM INTERFACE "${IDA_INCLUDE}")
target_compile_definitions(feeds_sdk INTERFACE "${IDA_PLATFORM_DEFINE}" __EA64__)
target_link_libraries(feeds_sdk INTERFACE "${IDA_KERNEL_LIBRARY}")

add_executable(ida-feeds-worker src/worker.cpp src/ida.cpp)
target_link_libraries(ida-feeds-worker PRIVATE feeds_core feeds_sdk "${IDA_LIBRARY}")
set_target_properties(ida-feeds-worker PROPERTIES
    BUILD_WITH_INSTALL_RPATH YES
    INSTALL_RPATH "${IDA_RUNTIME_DIR}"
)

add_library(ida_feeds_native MODULE src/plugin.cpp src/ida.cpp src/ida_apply.cpp)
target_link_libraries(ida_feeds_native PRIVATE feeds_core feeds_sdk)
set_target_properties(ida_feeds_native PROPERTIES PREFIX "" CXX_VISIBILITY_PRESET hidden)
if(APPLE)
    set_target_properties(ida_feeds_native PROPERTIES SUFFIX ".dylib")
endif()

foreach(target IN ITEMS feeds_core ida-feeds-worker ida_feeds_native)
    target_compile_options(${target} PRIVATE ${feeds_warnings})
endforeach()

if(BUILD_TESTING)
    add_executable(feeds-core-tests tests/core.cpp)
    target_include_directories(feeds-core-tests PRIVATE src)
    target_link_libraries(feeds-core-tests PRIVATE feeds_core)
    target_compile_options(feeds-core-tests PRIVATE ${feeds_warnings})
    add_test(NAME feeds-core COMMAND feeds-core-tests)
endif()

install(TARGETS ida_feeds_native
    LIBRARY DESTINATION "${IDA_PLUGIN_DIR}"
    RUNTIME DESTINATION "${IDA_PLUGIN_DIR}"
)
install(TARGETS ida-feeds-worker RUNTIME DESTINATION "${IDA_PLUGIN_DIR}/ida-feeds-support")
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/rust-git-tags.json" DESTINATION "${IDA_PLUGIN_DIR}/ida-feeds-support")

if(IDA_FEEDS_HCLI_PACKAGE)
    if(APPLE)
        set(feeds_platform macos)
    elseif(WIN32)
        set(feeds_platform windows)
    else()
        set(feeds_platform linux)
    endif()
    if(ida_arch STREQUAL "arm64")
        set(feeds_arch aarch64)
    else()
        set(feeds_arch x86_64)
    endif()

    string(JSON feeds_metadata SET "${feeds_metadata}" plugin platforms "[\"${feeds_platform}-${feeds_arch}\"]")
    string(JSON feeds_metadata SET "${feeds_metadata}" plugin idaVersions "\"==${ida_version}\"")
    file(CONFIGURE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/ida-plugin.json" CONTENT "${feeds_metadata}\n" @ONLY)
    install(FILES "${CMAKE_CURRENT_BINARY_DIR}/ida-plugin.json" README.md DESTINATION "${IDA_PLUGIN_DIR}")
endif()
