#pragma once

#include "process.hpp"

#include <atomic>
#include <istream>
#include <ostream>

namespace feeds {
struct Match {
    std::uint64_t address;
    std::string name;
};

struct ProbeResult {
    std::optional<int> modules;
    std::vector<Match> matches;
    std::string error;
};

struct ProbeBatch {
    std::vector<ProbeResult> results;
    std::atomic_size_t completed{0};
};

void write_result(std::ostream &output, const ProbeResult &result);
ProbeResult read_result(std::istream &input);
void probe_batch(const fs::path &worker, const fs::path &snapshot, std::span<const fs::path> files,
                 unsigned concurrency, ProbeBatch &batch, std::stop_token stop, const fs::path &runtime = {});
} // namespace feeds
