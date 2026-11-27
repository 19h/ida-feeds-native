#pragma once

#include "probe.hpp"

namespace feeds {

struct ProbeCoverageInput {
    std::span<const Match> matches;
    std::uint32_t cost;
};

struct ProbeCoveragePlan {
    std::vector<std::size_t> indices;
    std::size_t claims = 0;
};

ProbeCoveragePlan cover_probe_matches(std::span<const ProbeCoverageInput> inputs);

} // namespace feeds
