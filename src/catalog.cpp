#include "catalog.hpp"
#include "platform.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <fstream>
#include <stdexcept>
#include <thread>
#include <unordered_set>

namespace feeds {
namespace {

constexpr unsigned minimum_version = 4;
constexpr unsigned current_version = 11;
constexpr std::array<unsigned, current_version - minimum_version + 1> title_offsets{35, 37, 41, 41,
                                                                                    43, 43, 45, 46};
constexpr unsigned header_size = title_offsets.back();
constexpr unsigned title_size_offset = 34;
constexpr unsigned flags_offset = 16;
constexpr unsigned startup_flag = 1;

std::uint32_t read_little_endian(const unsigned char *data, unsigned count) {
    std::uint32_t value = 0;
    for (unsigned i = 0; i < count; ++i) {
        value |= std::uint32_t(data[i]) << (i * 8);
    }
    return value;
}

} // namespace

std::string lowercase(std::string value) {
    for (auto &ch : value) {
        if (ch >= 'A' && ch <= 'Z') {
            ch += 'a' - 'A';
        }
    }
    return value;
}

unsigned worker_count() {
    return std::clamp(std::thread::hardware_concurrency(), 1U, max_probe_workers);
}

std::optional<Signature> read_signature(const fs::path &path) {
    std::ifstream input(path, std::ios::binary);
    std::array<unsigned char, header_size + 255 + 1> data{};
    input.read(reinterpret_cast<char *>(data.data()), data.size());

    const auto size = static_cast<std::size_t>(input.gcount());
    if (size < header_size || !std::equal(data.begin(), data.begin() + 6, "IDASGN")) {
        return {};
    }

    const unsigned version = data[6];
    if (version < minimum_version || version > current_version) {
        return {};
    }

    const auto title_offset = title_offsets[version - minimum_version];
    const auto title_size = data[title_size_offset];
    if (title_offset + title_size >= size) {
        return {};
    }

    const auto modules =
        version < 6 ? read_little_endian(data.data() + 18, 2) : read_little_endian(data.data() + 37, 4);
    const auto formats = read_little_endian(data.data() + 8, 4);
    const bool startup = (data[flags_offset] & startup_flag) != 0;
    std::string title(reinterpret_cast<const char *>(data.data() + title_offset), title_size);

    for (char &ch : title) {
        if (static_cast<unsigned char>(ch) < 32 || ch == 127) {
            ch = ' ';
        }
    }

    return Signature{path, std::move(title), modules, formats, data[7], data[6], startup};
}

Catalog scan_catalog(const fs::path &root, unsigned workers, std::stop_token stop) {
    Catalog result;
    std::error_code error;
    auto canonical_root = fs::canonical(root, error);
    if (error) {
        throw std::runtime_error(path_text(root) + ": " + error.message());
    }
    if (!fs::is_directory(canonical_root)) {
        throw std::runtime_error(path_text(root) + " is not a directory");
    }

    std::vector<fs::path> directories{canonical_root};
    std::unordered_set<fs::path> visited{canonical_root};
    std::unordered_set<fs::path> seen;
    std::vector<fs::path> files;

    while (!directories.empty() && !stop.stop_requested()) {
        auto directory = std::move(directories.back());
        directories.pop_back();

        fs::directory_iterator it(directory, error), end;
        if (error) {
            ++result.unreadable;
        }
        while (it != end && !stop.stop_requested()) {
            const auto &entry = *it;
            const auto status = entry.status(error);
            if (error) {
                ++result.unreadable;
            } else if (fs::is_directory(status) ||
                       (fs::is_regular_file(status) &&
                        lowercase(path_text(entry.path().extension())) == ".sig")) {
                auto path = fs::canonical(entry.path(), error);
                if (error) {
                    ++result.unreadable;
                } else if (fs::is_directory(status)) {
                    if (visited.insert(path).second) {
                        directories.push_back(std::move(path));
                    }
                } else if (seen.insert(path).second) {
                    files.push_back(std::move(path));
                }
            }
            it.increment(error);
            if (error) {
                ++result.unreadable;
            }
        }
    }

    std::vector<std::optional<Signature>> parsed(files.size());
    std::atomic_size_t next{0};
    std::vector<std::jthread> threads;
    const auto count = std::min<std::size_t>(std::clamp(workers, 1U, 32U), files.size());

    for (std::size_t i = 0; i < count; ++i) {
        threads.emplace_back([&](std::stop_token thread_stop) {
            while (!stop.stop_requested() && !thread_stop.stop_requested()) {
                const auto index = next.fetch_add(1, std::memory_order_relaxed);
                if (index >= files.size()) {
                    break;
                }
                parsed[index] = read_signature(files[index]);
            }
        });
    }
    for (auto &thread : threads) {
        thread.join();
    }

    result.entries.reserve(files.size());
    for (auto &item : parsed) {
        if (item) {
            result.entries.push_back(std::move(*item));
        } else {
            ++result.rejected;
        }
    }
    std::ranges::sort(result.entries, {}, &Signature::path);
    return result;
}
} // namespace feeds
