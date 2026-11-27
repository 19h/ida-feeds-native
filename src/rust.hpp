#pragma once

#include "process.hpp"

#include <array>
#include <string_view>

namespace feeds {
struct RustTarget {
    std::string_view triple;
    std::string_view pattern_tool;
};

inline constexpr std::array rust_targets{
    RustTarget{"aarch64-apple-darwin", "pmacho"},
    RustTarget{"aarch64-pc-windows-msvc", "pcf"},
    RustTarget{"aarch64-unknown-linux-gnu", "pelf"},
    RustTarget{"i686-pc-windows-gnu", "pcf"},
    RustTarget{"i686-pc-windows-msvc", "pcf"},
    RustTarget{"i686-unknown-linux-gnu", "pelf"},
    RustTarget{"x86_64-apple-darwin", "pmacho"},
    RustTarget{"x86_64-pc-windows-gnu", "pcf"},
    RustTarget{"x86_64-pc-windows-msvc", "pcf"},
    RustTarget{"x86_64-unknown-linux-gnu", "pelf"},
    RustTarget{"x86_64-unknown-none", "pelf"},
};

struct RustIdentity {
    std::string version;
    std::string commit;
};

struct RustRequest {
    std::string version;
    std::string target;
    std::string commit;
    fs::path flair;
    fs::path output;
};

RustIdentity identify_rust(const fs::path &binary, const fs::path &tags, std::stop_token stop = {});
std::vector<std::string> rust_releases(const fs::path &tags);
std::vector<std::string> parse_rust_manifest_index(const fs::path &index);
std::vector<std::string> fetch_rust_manifest_index(std::stop_token stop);
std::string rust_manifest_url(std::string_view version);
fs::path generate_rust_signature(const RustRequest &request, std::stop_token stop);
} // namespace feeds
