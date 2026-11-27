#pragma once

#include "catalog.hpp"

#include <span>

namespace feeds {

struct ApplicationResult {
    std::size_t completed = 0;
    std::size_t refused = 0;
    std::size_t removed = 0;
    std::size_t unqueued = 0;
    bool cancelled = false;
};

ApplicationResult apply_signatures(std::span<const fs::path> signatures);

} // namespace feeds
