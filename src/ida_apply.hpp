#pragma once

#include "catalog_model.hpp"

namespace feeds {

struct ApplicationResult {
    std::size_t completed = 0;
    std::size_t refused = 0;
    std::size_t removed = 0;
    std::size_t unqueued = 0;
    std::size_t restricted_scans = 0;
    std::size_t candidate_addresses = 0;
    bool cancelled = false;
};

ApplicationResult apply_signatures(const ApplicationBatch &batch);

} // namespace feeds
