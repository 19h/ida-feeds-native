#pragma once

#include "probe.hpp"

#include <span>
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

struct SignatureStamp {
    fs::file_time_type modified;
    std::uintmax_t size;

    bool operator==(const SignatureStamp &) const = default;
};

std::optional<SignatureStamp> signature_stamp(const fs::path &path);

struct DatabaseRevision {
    std::uint64_t analysis;
    std::uint32_t changes;

    bool operator==(const DatabaseRevision &) const = default;
};

struct ProbeSelection {
    std::vector<fs::path> paths;
    std::size_t reused = 0;
    std::size_t already_applied = 0;
    std::size_t already_queued = 0;
    std::size_t startup = 0;
};

struct ApplicationBatch {
    std::vector<fs::path> paths;
    std::size_t skipped_no_match = 0;
    std::size_t skipped_without_addresses = 0;
    std::size_t skipped_redundant = 0;
    std::size_t covered_probe_claims = 0;
    std::unordered_map<fs::path, std::vector<std::uint64_t>> candidates;
};

enum class ApplicationScope { scan_signatures, probed_addresses, covering_signatures };

class CatalogModel {
public:
    void replace(Catalog catalog, const fs::path &root);
    void record_probe(fs::path path, ProbeResult result, DatabaseRevision revision,
                      std::optional<SignatureStamp> stamp);
    bool set_applied(AppliedSignatures applied);
    void set_matches_only(bool matches_only);
    void rebuild_visible();

    ProbeSelection probe_selection(std::span<const std::size_t> selection, DatabaseRevision revision) const;
    ApplicationBatch application_batch(std::span<const std::size_t> selection,
                                       std::optional<DatabaseRevision> revision,
                                       ApplicationScope scope = ApplicationScope::scan_signatures) const;
    std::optional<CatalogRow> row(std::size_t n) const;
    std::size_t visible_count() const;
    bool empty() const;

private:
    struct CachedProbe {
        ProbeResult result;
        DatabaseRevision revision;
        std::optional<SignatureStamp> stamp;
    };

    const ProbeResult *current_probe(const fs::path &path, DatabaseRevision revision) const;
    bool matches(const fs::path &path) const;

    Catalog catalog_;
    std::vector<std::string> labels_;
    std::vector<std::size_t> visible_;
    std::unordered_map<fs::path, CachedProbe> probes_;
    AppliedSignatures applied_;
    bool matches_only_ = false;
};

} // namespace feeds
