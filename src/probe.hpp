#pragma once

#include "process.hpp"

#include <atomic>
#include <istream>
#include <ostream>

namespace feeds {
inline constexpr std::size_t max_probe_addresses = 1'000'000;

struct Match {
    std::uint64_t address;
    std::string name;
};

struct ProbeResult {
    std::optional<int> modules;
    std::vector<Match> matches;
    std::string error;
    std::vector<std::uint64_t> candidates{};
};

struct ProbeBatch {
    std::vector<ProbeResult> results;
    std::atomic_size_t completed{0};
};

enum class ProbeResultFormat { matches, matches_and_candidates };

void write_result(std::ostream &output, const ProbeResult &result,
                  ProbeResultFormat format = ProbeResultFormat::matches);
ProbeResult read_result(std::istream &input, ProbeResultFormat format = ProbeResultFormat::matches);
void probe_batch(const fs::path &worker, const fs::path &snapshot, std::span<const fs::path> files,
                 unsigned concurrency, ProbeBatch &batch, std::stop_token stop, const fs::path &runtime = {});
} // namespace feeds
