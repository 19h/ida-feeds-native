#include "catalog_model.hpp"
#include "platform.hpp"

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

ApplicationBatch CatalogModel::application_batch(std::span<const std::size_t> selection,
                                                 std::optional<DatabaseRevision> revision,
                                                 ApplicationScope scope) const {
    ApplicationBatch batch;
    batch.paths.reserve(selection.size());

    for (const auto index : selection) {
        if (index >= visible_.size()) {
            continue;
        }

        const auto &signature = catalog_.entries[visible_[index]];
        if (signature.startup || applied_.contains(signature.path)) {
            continue;
        }

        const ProbeResult *current = nullptr;
        const auto probe = probes_.find(signature.path);
        if (revision && probe != probes_.end()) {
            const auto &cached = probe->second;
            if (cached.revision == *revision && cached.result.error.empty() && cached.stamp &&
                cached.stamp == signature_stamp(signature.path)) {
                current = &cached.result;
            }
        }

        if (current != nullptr && current->modules == 0 && current->matches.empty()) {
            ++batch.skipped_no_match;
            continue;
        }
        if (scope == ApplicationScope::probed_addresses) {
            if (current == nullptr || current->candidates.empty()) {
                ++batch.skipped_without_addresses;
                continue;
            }
            batch.candidates.emplace(signature.path, current->candidates);
        }

        batch.paths.push_back(signature.path);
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
