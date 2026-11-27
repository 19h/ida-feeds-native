#pragma once

#include "catalog.hpp"

#include <chrono>
#include <functional>
#include <span>
#include <string_view>

namespace feeds {
class TempDirectory {
public:
    explicit TempDirectory(const fs::path &parent = fs::temp_directory_path());
    ~TempDirectory();
    TempDirectory(const TempDirectory &) = delete;
    TempDirectory &operator=(const TempDirectory &) = delete;
    const fs::path &path() const {
        return path_;
    }

private:
    fs::path path_;
};

int run_process(std::span<const std::string> arguments, const fs::path &log, std::stop_token stop = {},
                std::chrono::seconds timeout = std::chrono::minutes(20),
                const std::function<bool()> &poll = {}, const fs::path &runtime = {});
int monitor_process(std::string_view program, std::stop_token stop, std::chrono::seconds timeout,
                    const std::function<bool()> &poll, const std::function<std::optional<int>()> &status);
std::string tail(const fs::path &file, std::size_t limit = 2048);
} // namespace feeds
