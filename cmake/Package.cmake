cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED PACKAGE_TARGET OR NOT DEFINED BUILD_ROOT)
    message(FATAL_ERROR "Set PACKAGE_TARGET and BUILD_ROOT.")
endif()

get_filename_component(source "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)
get_filename_component(build "${BUILD_ROOT}/${PACKAGE_TARGET}" ABSOLUTE)
set(stage "${build}/stage")
set(plugin_dir plugins)
if(HCLI_PACKAGE)
    set(stage "${build}/hcli-stage")
    set(plugin_dir ida-feeds-native)
endif()
set(configure
    -S "${source}" -B "${build}"
    -DCMAKE_BUILD_TYPE=Release
    -DBUILD_TESTING=ON
    "-DIDA_PLUGIN_DIR:STRING=${plugin_dir}"
    "-DIDA_FEEDS_HCLI_PACKAGE:BOOL=${HCLI_PACKAGE}"
    "-DIDA_SDK:PATH=${IDA_SDK}"
)
if(CMAKE_HOST_WIN32 AND NOT WINDOWS_TOOLCHAIN_FILE)
    if(PACKAGE_TARGET STREQUAL "windows-arm64")
        list(APPEND configure -A ARM64)
    else()
        list(APPEND configure -A x64)
    endif()
else()
    list(APPEND configure -G Ninja)
endif()
if(WINDOWS_TOOLCHAIN_FILE)
    list(APPEND configure "-DCMAKE_TOOLCHAIN_FILE=${WINDOWS_TOOLCHAIN_FILE}")
endif()
if(PACKAGE_TARGET STREQUAL "macos-arm64")
    list(APPEND configure -DCMAKE_OSX_ARCHITECTURES=arm64)
elseif(PACKAGE_TARGET STREQUAL "macos-x64")
    list(APPEND configure -DCMAKE_OSX_ARCHITECTURES=x86_64)
endif()

execute_process(COMMAND "${CMAKE_COMMAND}" ${configure} COMMAND_ERROR_IS_FATAL ANY)
execute_process(COMMAND "${CMAKE_COMMAND}" --build "${build}" --config Release --parallel COMMAND_ERROR_IS_FATAL ANY)
if(NOT WINDOWS_TOOLCHAIN_FILE)
    execute_process(
        COMMAND ctest --test-dir "${build}" -C Release --output-on-failure --no-tests=error
        COMMAND_ERROR_IS_FATAL ANY
    )
endif()
execute_process(
    COMMAND "${CMAKE_COMMAND}" --install "${build}" --config Release --prefix "${stage}"
    COMMAND_ERROR_IS_FATAL ANY
)

if(HCLI_PACKAGE)
    file(READ "${stage}/${plugin_dir}/ida-plugin.json" metadata)
    string(JSON platform GET "${metadata}" plugin platforms 0)
    string(REGEX REPLACE "-aarch64$" "-arm64" platform "${platform}")
    string(REGEX REPLACE "-x86_64$" "-x64" platform "${platform}")
    if(NOT platform STREQUAL PACKAGE_TARGET)
        message(FATAL_ERROR "Requested ${PACKAGE_TARGET}, but staged a package for ${platform}.")
    endif()
endif()
if(HCLI_PACKAGE OR PACKAGE_TARGET MATCHES "^windows-")
    set(archive "ida-feeds-${PACKAGE_TARGET}.zip")
    set(archive_options cf "${build}/${archive}" --format=zip)
else()
    set(archive "ida-feeds-${PACKAGE_TARGET}.tar.gz")
    set(archive_options czf "${build}/${archive}")
endif()

execute_process(
    COMMAND "${CMAKE_COMMAND}" -E tar ${archive_options} "${plugin_dir}"
    WORKING_DIRECTORY "${stage}" COMMAND_ERROR_IS_FATAL ANY
)
message(STATUS "Package: ${build}/${archive}")
