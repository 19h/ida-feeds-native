#pragma once

#include "probe.hpp"

#include <unordered_map>

namespace feeds {

struct AppliedSignature {
    bool applied;
    int modules;

    bool operator==(const AppliedSignature &) const = default;
};

using AppliedSignatures = std::unordered_map<fs::path, AppliedSignature>;

struct CatalogRow {
    const Signature &signature;
    const std::string &label;
    const AppliedSignature *applied;
    const ProbeResult *probe;
};

class CatalogModel {
public:
    void replace(Catalog catalog, const fs::path &root);
    void record_probe(fs::path path, ProbeResult result);
    bool set_applied(AppliedSignatures applied);
    void set_matches_only(bool matches_only);
    void rebuild_visible();

    std::optional<CatalogRow> row(std::size_t n) const;
    std::size_t visible_count() const;
    bool empty() const;

private:
    bool matches(const fs::path &path) const;

    Catalog catalog_;
    std::vector<std::string> labels_;
    std::vector<std::size_t> visible_;
    std::unordered_map<fs::path, ProbeResult> probes_;
    AppliedSignatures applied_;
    bool matches_only_ = false;
};

} // namespace feeds
