#include "catalog_model.hpp"
#include "platform.hpp"
#include "probe_coverage.hpp"

#include <algorithm>

namespace feeds {

std::optional<SignatureStamp> signature_stamp(const fs::path &path) {
    std::error_code error;
    const auto modified = fs::last_write_time(path, error);
    if (error) {
        return {};
    }

    const auto size = fs::file_size(path, error);
    if (error) {
        return {};
    }

    return SignatureStamp{modified, size};
}

void CatalogModel::replace(Catalog catalog, const fs::path &root) {
    std::vector<std::string> labels;
    labels.reserve(catalog.entries.size());

    for (const auto &signature : catalog.entries) {
        const auto relative = signature.path.lexically_relative(root);
        const bool within_root = !relative.empty() && *relative.begin() != "..";
        labels.push_back(path_text(within_root ? relative : signature.path));
    }

    catalog_ = std::move(catalog);
    labels_ = std::move(labels);
    probes_.clear();
    rebuild_visible();
}

void CatalogModel::record_probe(fs::path path, ProbeResult result, DatabaseRevision revision,
                                std::optional<SignatureStamp> stamp) {
    probes_.insert_or_assign(std::move(path), CachedProbe{std::move(result), revision, stamp});
}

bool CatalogModel::set_applied(AppliedSignatures applied) {
    if (applied == applied_) {
        return false;
    }

    applied_ = std::move(applied);
    if (matches_only_) {
        rebuild_visible();
    }

    return true;
}

void CatalogModel::set_matches_only(bool matches_only) {
    matches_only_ = matches_only;
    rebuild_visible();
}

void CatalogModel::rebuild_visible() {
    visible_.clear();
    for (std::size_t index = 0; index < catalog_.entries.size(); ++index) {
        if (!matches_only_ || matches(catalog_.entries[index].path)) {
            visible_.push_back(index);
        }
    }
}

const ProbeResult *CatalogModel::current_probe(const fs::path &path, DatabaseRevision revision) const {
    const auto probe = probes_.find(path);
    if (probe == probes_.end()) {
        return nullptr;
    }

    const auto &cached = probe->second;
    if (cached.revision == revision && cached.result.modules && cached.result.error.empty() && cached.stamp &&
        cached.stamp == signature_stamp(path)) {
        return &cached.result;
    }

    return nullptr;
}

ProbeSelection CatalogModel::probe_selection(std::span<const std::size_t> selection,
                                             DatabaseRevision revision) const {
    ProbeSelection result;
    result.paths.reserve(selection.size());

    for (const auto index : selection) {
        if (index >= visible_.size()) {
            continue;
        }

        const auto &signature = catalog_.entries[visible_[index]];
        if (const auto existing = applied_.find(signature.path); existing != applied_.end()) {
            if (existing->second.applied) {
                ++result.already_applied;
            } else {
                ++result.already_queued;
            }
            continue;
        }
        if (signature.startup) {
            ++result.startup;
            continue;
        }

        if (current_probe(signature.path, revision) != nullptr) {
            ++result.reused;
        } else {
            result.paths.push_back(signature.path);
        }
    }

    return result;
}

ApplicationBatch CatalogModel::application_batch(std::span<const std::size_t> selection,
                                                 std::optional<DatabaseRevision> revision,
                                                 ApplicationScope scope) const {
    ApplicationBatch batch;
    batch.paths.reserve(selection.size());
    std::vector<ProbeCoverageInput> coverage;

    for (const auto index : selection) {
        if (index >= visible_.size()) {
            continue;
        }

        const auto &signature = catalog_.entries[visible_[index]];
        if (signature.startup || applied_.contains(signature.path)) {
            continue;
        }

        const auto *current = revision ? current_probe(signature.path, *revision) : nullptr;

        if (current != nullptr && current->modules == 0 && current->matches.empty()) {
            ++batch.skipped_no_match;
            continue;
        }
        if (scope != ApplicationScope::scan_signatures) {
            if (current == nullptr || current->candidates.empty()) {
                ++batch.skipped_without_addresses;
                continue;
            }
            batch.candidates.emplace(signature.path, current->candidates);
        }
        if (scope == ApplicationScope::covering_signatures) {
            // Module count approximates decode work. A floor accounts for
            // the fixed costs of opening a file and scheduling a FLIRT pass.
            coverage.push_back({current->matches, std::max(signature.modules, 512U)});
        }

        batch.paths.push_back(signature.path);
    }

    if (!coverage.empty()) {
        const auto plan = cover_probe_matches(coverage);
        batch.covered_probe_claims = plan.claims;
        batch.skipped_redundant = batch.paths.size() - plan.indices.size();

        std::vector<fs::path> selected;
        selected.reserve(plan.indices.size());
        auto keep = plan.indices.begin();
        for (std::size_t index = 0; index < batch.paths.size(); ++index) {
            auto &path = batch.paths[index];
            if (keep != plan.indices.end() && *keep == index) {
                selected.push_back(std::move(path));
                ++keep;
            } else {
                batch.candidates.erase(path);
            }
        }
        batch.paths = std::move(selected);
    }

    return batch;
}

std::optional<CatalogRow> CatalogModel::row(std::size_t n) const {
    if (n >= visible_.size()) {
        return {};
    }

    const auto index = visible_[n];
    const auto &signature = catalog_.entries[index];
    const auto applied = applied_.find(signature.path);
    const auto probe = probes_.find(signature.path);

    return CatalogRow{signature, labels_[index], applied != applied_.end() ? &applied->second : nullptr,
                      probe != probes_.end() ? &probe->second.result : nullptr};
}

std::size_t CatalogModel::visible_count() const {
    return visible_.size();
}

bool CatalogModel::empty() const {
    return catalog_.entries.empty();
}

bool CatalogModel::matches(const fs::path &path) const {
    const auto applied = applied_.find(path);
    if (applied != applied_.end() && applied->second.modules > 0) {
        return true;
    }

    const auto probe = probes_.find(path);
    return probe != probes_.end() &&
           (probe->second.result.modules.value_or(0) > 0 || !probe->second.result.matches.empty());
}

} // namespace feeds
