#pragma once

#include "process.hpp"

namespace feeds {
struct RustIdentity {
    std::string version;
    std::string commit;
};

struct RustRequest {
    std::string version;
    std::string target;
    std::string commit;
    fs::path flair;
    fs::path output;
};

RustIdentity identify_rust(const fs::path &binary, const fs::path &tags, std::stop_token stop = {});
fs::path generate_rust_signature(const RustRequest &request, std::stop_token stop);
} // namespace feeds
