#pragma once

#include "probe.hpp"

namespace feeds {
ProbeResult probe_signature(const fs::path &signature);
bool apply_signature(const fs::path &signature);
} // namespace feeds
