#include "platform.hpp"
#include "process.hpp"

#include <array>
#include <cstdlib>
#include <fstream>
#include <stdexcept>
#include <system_error>

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#include <dlfcn.h>
#ifdef __APPLE__
#include <sys/clonefile.h>
#endif
#endif

namespace feeds {
#ifdef _WIN32
namespace {
std::wstring environment_value(const wchar_t *name) {
    const auto required = GetEnvironmentVariableW(name, nullptr, 0);
    if (required == 0) {
        return {};
    }

    std::wstring value(required, L'\0');
    const auto size = GetEnvironmentVariableW(name, value.data(), required);
    if (size == 0 || size >= required) {
        return {};
    }
    value.resize(size);
    return value;
}
} // namespace
#endif

std::string path_text(const fs::path &path) {
#ifdef _WIN32
    const auto utf8 = path.u8string();
    return {reinterpret_cast<const char *>(utf8.data()), utf8.size()};
#else
    return path.native();
#endif
}

fs::path text_path(std::string_view text) {
#ifdef _WIN32
    return fs::path(std::u8string(text.begin(), text.end()));
#else
    return fs::path(text);
#endif
}

fs::path executable_path(fs::path path) {
#ifdef _WIN32
    path += L".exe";
#endif
    return path;
}

void prepare_bundled_executable(const fs::path &path) {
#ifdef _WIN32
    (void)path;
#else
    const auto status = fs::symlink_status(path);
    if (fs::is_regular_file(status) && (status.permissions() & fs::perms::owner_exec) == fs::perms::none) {
        // Some HCLI versions extract Unix ZIP files without restoring execute permissions.
        fs::permissions(path, fs::perms::owner_exec, fs::perm_options::add | fs::perm_options::nofollow);
    }
#endif
}

fs::path module_path(const void *address) {
#ifdef _WIN32
    HMODULE module = nullptr;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           static_cast<LPCWSTR>(address), &module)) {
        std::wstring path(512, L'\0');
        for (;;) {
            const auto size = GetModuleFileNameW(module, path.data(), static_cast<DWORD>(path.size()));
            if (size == 0) {
                break;
            }
            if (size < path.size()) {
                path.resize(size);
                return fs::path(path);
            }
            path.resize(path.size() * 2);
        }
    }
#else
    Dl_info info{};
    if (dladdr(address, &info) != 0 && info.dli_fname != nullptr) {
        return fs::path(info.dli_fname);
    }
#endif
    throw std::runtime_error("Cannot locate native plugin");
}

fs::path system_tool(std::string_view name) {
#ifdef _WIN32
    std::wstring directory(MAX_PATH, L'\0');
    const auto size = GetSystemDirectoryW(directory.data(), static_cast<UINT>(directory.size()));
    if (size == 0 || size >= directory.size()) {
        throw std::runtime_error("Cannot locate the Windows system directory");
    }
    directory.resize(size);
    return executable_path(fs::path(directory) / text_path(name));
#else
    return fs::path("/usr/bin") / name;
#endif
}

fs::path default_signature_root() {
#ifdef _WIN32
    if (const auto configured = environment_value(L"IDAUSR"); !configured.empty()) {
        const std::wstring_view paths(configured);
        return fs::path(paths.substr(0, paths.find(L';'))) / "sig";
    }
    if (const auto appdata = environment_value(L"APPDATA"); !appdata.empty()) {
        return fs::path(appdata) / "Hex-Rays" / "IDA Pro" / "sig";
    }
#else
    if (const auto *configured = std::getenv("IDAUSR"); configured != nullptr && *configured != '\0') {
        const std::string_view paths(configured);
        return fs::path(paths.substr(0, paths.find(':'))) / "sig";
    }
    if (const auto *home = std::getenv("HOME"); home != nullptr && *home != '\0') {
        return fs::path(home) / ".idapro" / "sig";
    }
#endif
    throw std::runtime_error("Cannot locate the IDA user directory. Specify the signature directory.");
}

void copy_snapshot(const fs::path &source, const fs::path &destination) {
#ifdef __APPLE__
    if (clonefile(source.c_str(), destination.c_str(), 0) == 0) {
        return;
    }
#endif
    fs::copy_file(source, destination);
}

std::string archive_sha256(const fs::path &archive, const fs::path &log, std::stop_token stop) {
#ifdef _WIN32
    (void)log;
    std::ifstream input(archive, std::ios::binary);
    if (!input) {
        throw std::runtime_error("Cannot open Rust archive for SHA-256 verification");
    }

    // The algorithm pseudo-handle keeps Windows responsible for provider lifetime.
    struct Hash {
        BCRYPT_HASH_HANDLE handle = nullptr;
        ~Hash() {
            if (handle != nullptr) {
                BCryptDestroyHash(handle);
            }
        }
    } hash;
    if (BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &hash.handle, nullptr, 0, nullptr, 0, 0) < 0) {
        throw std::runtime_error("Cannot initialize SHA-256");
    }
    std::array<unsigned char, 64 * 1024> bytes;
    while (input) {
        if (stop.stop_requested()) {
            throw std::runtime_error("Cancelled");
        }
        input.read(reinterpret_cast<char *>(bytes.data()), bytes.size());
        const auto count = static_cast<ULONG>(input.gcount());
        if (count != 0 && BCryptHashData(hash.handle, bytes.data(), count, 0) < 0) {
            throw std::runtime_error("Cannot update SHA-256");
        }
    }

    constexpr ULONG digest_size = 32;
    std::array<unsigned char, digest_size> digest;
    if (!input.eof() || BCryptFinishHash(hash.handle, digest.data(), digest_size, 0) < 0) {
        throw std::runtime_error("Cannot complete SHA-256");
    }

    constexpr std::string_view hex = "0123456789abcdef";
    std::string result;
    result.reserve(digest.size() * 2);
    for (const auto byte : digest) {
        result.push_back(hex[byte >> 4]);
        result.push_back(hex[byte & 0xf]);
    }
    return result;
#else
#ifdef __APPLE__
    const std::array args{path_text(system_tool("shasum")), std::string("-a"), std::string("256"),
                          path_text(archive)};
#else
    const std::array args{path_text(system_tool("sha256sum")), path_text(archive)};
#endif
    if (run_process(args, log, stop) != 0) {
        throw std::runtime_error("Cannot compute Rust archive SHA-256: " + tail(log));
    }
    return tail(log, 4096).substr(0, 64);
#endif
}
} // namespace feeds
