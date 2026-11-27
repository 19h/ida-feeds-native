#include "probe_coverage.hpp"

#include <algorithm>
#include <queue>
#include <string_view>
#include <unordered_map>

namespace feeds {
namespace {

struct Claim {
    std::uint64_t address;
    std::string_view name;

    bool operator==(const Claim &) const = default;
};

struct ClaimHash {
    std::size_t operator()(const Claim &claim) const noexcept {
        const auto name = std::hash<std::string_view>{}(claim.name);
        const auto address = std::hash<std::uint64_t>{}(claim.address);
        return name ^ (address + (name << 6) + (name >> 2));
    }
};

struct Candidate {
    std::size_t index;
    std::uint64_t remaining;
    std::uint32_t cost;

    bool operator<(const Candidate &other) const {
        const auto score = remaining * other.cost;
        const auto other_score = other.remaining * cost;
        if (score != other_score) {
            return score < other_score;
        }
        if (remaining != other.remaining) {
            return remaining < other.remaining;
        }
        return index > other.index;
    }
};

struct FirstClaim {
    std::string_view name;
    std::size_t signature;
};

} // namespace

ProbeCoveragePlan cover_probe_matches(std::span<const ProbeCoverageInput> inputs) {
    ProbeCoveragePlan plan;
    std::unordered_map<Claim, std::size_t, ClaimHash> claim_ids;
    std::unordered_map<std::uint64_t, FirstClaim> first_claims;
    std::vector<std::vector<std::size_t>> owners;
    std::vector<std::vector<std::size_t>> signature_claims(inputs.size());
    std::vector<std::size_t> remaining(inputs.size());
    std::vector<bool> required(inputs.size());
    std::priority_queue<Candidate> candidates;

    for (std::size_t index = 0; index < inputs.size(); ++index) {
        auto &claims = signature_claims[index];
        for (const auto &match : inputs[index].matches) {
            const auto [entry, inserted] = claim_ids.try_emplace({match.address, match.name}, owners.size());
            if (inserted) {
                owners.emplace_back();
                const auto [first, first_at_address] =
                    first_claims.try_emplace(match.address, FirstClaim{match.name, index});
                if (!first_at_address && first->second.name != match.name) {
                    required[first->second.signature] = true;
                }
            }

            const auto id = entry->second;
            auto &claim_owners = owners[id];
            if (claim_owners.empty() || claim_owners.back() != index) {
                claim_owners.push_back(index);
                claims.push_back(id);
            }
        }

        remaining[index] = claims.size();
        if (claims.empty()) {
            plan.indices.push_back(index);
        } else {
            candidates.push({index, claims.size(), std::max(1U, inputs[index].cost)});
        }
    }

    plan.claims = claim_ids.size();
    std::vector<bool> covered(plan.claims);
    const auto select = [&](std::size_t index) {
        plan.indices.push_back(index);
        for (const auto id : signature_claims[index]) {
            if (!covered[id]) {
                covered[id] = true;
                for (const auto owner : owners[id]) {
                    --remaining[owner];
                }
            }
        }
    };

    // Keep the earliest observed claimant at contested addresses. Replacing
    // it with a later duplicate could move a competing name ahead of it.
    for (std::size_t index = 0; index < required.size(); ++index) {
        if (required[index]) {
            select(index);
        }
    }

    while (!candidates.empty()) {
        auto candidate = candidates.top();
        candidates.pop();

        const auto gain = remaining[candidate.index];
        if (gain == 0) {
            continue;
        }
        if (candidate.remaining != gain) {
            // Only scores for signatures that share newly covered claims fall.
            // Refresh stale scores when they reach the top of the heap.
            candidate.remaining = gain;
            candidates.push(candidate);
            continue;
        }

        select(candidate.index);
    }

    // Apply in the user's original selection order, independently of the
    // order in which the greedy planner found the signatures.
    std::ranges::sort(plan.indices);
    return plan;
}

} // namespace feeds
