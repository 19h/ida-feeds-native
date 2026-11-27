#!/usr/bin/env bash
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
package_target="$1"
triple="$2"
toolchain="${WINDOWS_TOOLCHAIN_FILE:-}"

if [[ -z "$toolchain" && -n "${XWIN_ROOT:-}" ]]; then
    export FEEDS_WINDOWS_ARCH="${triple%%-*}"
    toolchain="$root/cmake/WindowsClangMSVC.cmake"
fi
if [[ -z "$toolchain" ]]; then
    export XWIN_CACHE_DIR="${XWIN_CACHE_DIR:-$root/build/xwin/$package_target}"
    if ! xwin_environment="$(cargo xwin env --target "$triple")"; then
        echo "Could not prepare $triple with cargo xwin. Set XWIN_ROOT to an existing xwin splat." >&2
        exit 1
    fi
    eval "$xwin_environment"
    toolchain_variable="CMAKE_TOOLCHAIN_FILE_${triple//-/_}"
    toolchain="${!toolchain_variable:-}"
fi
if [[ -z "$toolchain" ]]; then
    echo "No Windows CMake toolchain found for $triple." >&2
    exit 1
fi

"${CMAKE:-cmake}" \
    "-DPACKAGE_TARGET=$package_target" \
    "-DBUILD_ROOT=${PACKAGE_BUILD_ROOT:-$root/build/packages}" \
    "-DIDA_SDK=${IDA_SDK:-}" \
    "-DHCLI_PACKAGE=${HCLI_PACKAGE:-OFF}" \
    "-DWINDOWS_TOOLCHAIN_FILE=$toolchain" \
    -P "$root/cmake/Package.cmake"
