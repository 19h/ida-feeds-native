#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <stop_token>
#include <string>
#include <vector>

namespace feeds {
namespace fs = std::filesystem;

struct Signature {
    fs::path path;
    std::string title;
    std::uint32_t modules;
    std::uint32_t formats;
    std::uint8_t processor;
    std::uint8_t version;
    bool startup;
};

struct Catalog {
    std::vector<Signature> entries;
    std::size_t unreadable = 0;
    std::size_t rejected = 0;
};

std::optional<Signature> read_signature(const fs::path &path);
Catalog scan_catalog(const fs::path &root, unsigned workers, std::stop_token stop = {});
inline constexpr unsigned max_probe_workers = 16;
unsigned worker_count();
std::string lowercase(std::string value);
} // namespace feeds
