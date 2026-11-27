#include "process.hpp"

#include <algorithm>
#include <fstream>
#include <stdexcept>
#include <thread>

namespace feeds {
TempDirectory::~TempDirectory() {
    std::error_code error;
    fs::remove_all(path_, error);
}

int monitor_process(std::string_view program, std::stop_token stop, std::chrono::seconds timeout,
                    const std::function<bool()> &poll, const std::function<std::optional<int>()> &status) {
    using namespace std::chrono_literals;

    auto next_poll = std::chrono::steady_clock::now();
    auto deadline = next_poll + timeout;
    for (;;) {
        if (const auto code = status()) {
            return *code;
        }
        const auto now = std::chrono::steady_clock::now();
        if (stop.stop_requested() || now >= deadline) {
            throw std::runtime_error(stop.stop_requested() ? "Cancelled"
                                                           : std::string(program) + " timed out");
        }
        if (poll && now >= next_poll) {
            if (poll()) {
                deadline = now + timeout;
            }
            next_poll = now + 100ms;
        }
        std::this_thread::sleep_for(25ms);
    }
}

std::string tail(const fs::path &file, std::size_t limit) {
    std::ifstream input(file, std::ios::binary | std::ios::ate);
    const auto size = input.tellg();
    if (size <= 0) {
        return {};
    }

    const auto offset = std::min(static_cast<std::size_t>(size), limit);
    input.seekg(size - static_cast<std::streamoff>(offset));
    std::string text(offset, '\0');
    input.read(text.data(), offset);
    text.resize(input.gcount());
    return text;
}
} // namespace feeds
