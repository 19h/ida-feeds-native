#pragma once

#include <filesystem>
#include <stop_token>
#include <string>
#include <string_view>

namespace feeds {
namespace fs = std::filesystem;

std::string path_text(const fs::path &path);
fs::path text_path(std::string_view text);
fs::path executable_path(fs::path path);
void prepare_bundled_executable(const fs::path &path);
fs::path module_path(const void *address);
fs::path system_tool(std::string_view name);
fs::path default_signature_root();
void copy_snapshot(const fs::path &source, const fs::path &destination);
std::string archive_sha256(const fs::path &archive, const fs::path &log, std::stop_token stop);
} // namespace feeds
