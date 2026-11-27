#pragma once

#include "process.hpp"

#include <string_view>

namespace feeds {
struct RustArchive {
    std::string target;
    std::string url;
    std::string sha256;
};

struct RustDistribution {
    std::string version;
    std::string commit;
    std::vector<RustArchive> archives;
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
RustDistribution parse_rust_distribution(const fs::path &manifest, std::string version);
RustDistribution fetch_rust_distribution(std::string version, std::stop_token stop);
fs::path generate_rust_signature(const RustRequest &request, std::stop_token stop);
fs::path generate_rust_signature(const RustRequest &request, const RustDistribution &distribution,
                                 std::stop_token stop);
} // namespace feeds
