#include "ida_apply.hpp"
#include "ida_bridge.hpp"
#include "platform.hpp"

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <string_view>
#include <utility>

#include <ida.hpp>
#include <auto.hpp>
#include <funcs.hpp>
#include <idp.hpp>
#include <kernwin.hpp>

namespace feeds {
namespace {

class AnalysisState {
public:
    explicit AnalysisState(bool enabled) : was_enabled(enable_auto(enabled)) {}
    ~AnalysisState() {
        enable_auto(was_enabled);
    }

private:
    const bool was_enabled;
};

class SignatureApplicationUi final : private event_listener_t {
public:
    explicit SignatureApplicationUi(bool quiet) : database_(get_dbctx_id()), quiet_(quiet) {
        if (!hook_event_listener(HT_UI, this, nullptr)) {
            throw std::runtime_error("Cannot manage FLIRT loading notices");
        }
    }

private:
    ssize_t idaapi on_event(ssize_t event, va_list args) noexcept override {
        if ((event != ui_mbox && !(quiet_ && event == ui_msg)) || !is_main_thread() ||
            get_dbctx_id() != database_) {
            return 0;
        }

        if (event == ui_msg) {
            const auto *format = va_arg(args, const char *);
            if (format != nullptr) {
                const std::string_view message(format);
                return message == "Plan  FLIRT signature: %s\n" || message == "Using FLIRT signature: %s\n";
            }
            return 0;
        }

        const auto kind = va_arg(args, int);
        if (kind == mbox_wait) {
            const auto *format = va_arg(args, const char *);
            if (suppressed_depth_ != 0) {
                ++suppressed_depth_;
            } else if (format != nullptr && std::string_view(format) == "HIDECANCEL\nLoading signature %s") {
                suppressed_depth_ = 1;
                return 1;
            }
        } else if (kind == mbox_hide && suppressed_depth_ != 0) {
            --suppressed_depth_;
            // Consume the matching pop after any nested notices have closed.
            return suppressed_depth_ == 0 ? 1 : 0;
        }

        return 0;
    }

    const ssize_t database_;
    const bool quiet_;
    unsigned suppressed_depth_ = 0;
};

class ApplicationProgress final : private event_listener_t {
public:
    ApplicationProgress(std::size_t total, bool restricted)
        : database_(get_dbctx_id()), restricted_(restricted) {
        entries_.reserve(total);
        if (!hook_event_listener(HT_IDB, this, nullptr)) {
            throw std::runtime_error("Cannot monitor FLIRT application");
        }

        clr_cancelled();
        show_wait_box("NODELAY\nQueuing signatures 0 / %zu...", total);
    }

    ~ApplicationProgress() override {
        unhook_event_listener(HT_IDB, this);
        hide_wait_box();
    }

    void queue(const fs::path &signature, std::span<const std::uint64_t> candidates,
               ApplicationResult &result) {
        const int from = get_idasgn_qty();
        if (!apply_signature(signature)) {
            ++result.refused;
            msg("IDA Feeds: refused %s\n", path_text(signature).c_str());
        }

        const int end = get_idasgn_qty();
        if (end != from + 1) {
            // Some IDA versions automatically queue a legacy sibling as well.
            candidates = {};
        }

        for (int index = from; index < end; ++index) {
            qstring name;
            if (get_idasgn_desc(&name, nullptr, index) >= 0 && !name.empty()) {
                entries_.push_back({index, std::move(name), candidates});
            }
        }
    }

    void show_queuing(std::size_t attempted, std::size_t total) {
        using namespace std::chrono_literals;
        const auto now = std::chrono::steady_clock::now();
        if (now - last_update_ >= 100ms) {
            replace_wait_box("Queuing signatures %zu / %zu...", attempted, total);
            last_update_ = now;
        }
    }

    bool drain(ApplicationResult &result) {
        if (entries_.empty()) {
            return true;
        }

        applying_ = true;
        {
            const AnalysisState pause(false);
            show_applying(0);
            if (user_cancelled()) {
                applying_ = false;
                return false;
            }
        }

        const AnalysisState resume(true);
        const bool finished = restricted_ ? drain_candidates(result) : auto_wait();
        applying_ = false;
        return finished;
    }

    std::size_t completed() const {
        return static_cast<std::size_t>(std::ranges::count_if(
            entries_, [](const auto &entry) { return calc_idasgn_state(entry.index) == IDASGN_APPLIED; }));
    }

    std::size_t remove_pending() const {
        std::size_t removed = 0;

        // IDA renumbers entries after a deletion. Remove from the end so the
        // indices of earlier entries stay valid.
        for (auto it = entries_.rbegin(); it != entries_.rend(); ++it) {
            if (calc_idasgn_state(it->index) == IDASGN_PLANNED) {
                qstring name;
                if (get_idasgn_desc(&name, nullptr, it->index) >= 0 && name == it->name &&
                    del_idasgn(it->index) == IDASGN_OK) {
                    ++removed;
                }
            }
        }

        return removed;
    }

private:
    struct QueueEntry {
        int index;
        qstring name;
        std::span<const std::uint64_t> candidates;
    };

    bool drain_candidates(ApplicationResult &result) {
        while (auto_make_step(0, BADADDR)) {
            const auto *entry = std::exchange(loaded_, nullptr);
            if (entry != nullptr && !entry->candidates.empty()) {
                restrict_scan(*entry, result);
            }

            // Yield to the Cancel button without letting IDA's idle loop
            // consume the next signature before its candidate list is installed.
            const AnalysisState pause(false);
            if (entry != nullptr && progress_due()) {
                show_applying(static_cast<std::size_t>(entry - entries_.data()));
            }
            if (user_cancelled()) {
                return false;
            }
        }
        return true;
    }

    void show_applying(std::size_t completed) {
        replace_wait_box("NODELAY\nApplying signatures %zu / %zu...", completed, entries_.size());
        last_update_ = std::chrono::steady_clock::now();
    }

    bool progress_due() const {
        using namespace std::chrono_literals;
        return std::chrono::steady_clock::now() - last_update_ >= 75ms;
    }

    static void restrict_scan(const QueueEntry &entry, ApplicationResult &result) {
        const auto first = inf_get_min_ea();
        const auto last = inf_get_max_ea();
        const auto candidates = entry.candidates;

        // The load notification precedes IDA seeding AU_LIBF with the whole
        // database. Replace that seed only after the load step has returned.
        if (entry.index != get_current_idasgn() || peek_auto_queue(0, AU_LIBF) != first ||
            candidates.front() < first || candidates.back() >= last) {
            return;
        }

        auto_unmark(first, last, AU_LIBF);
        for (const auto address : candidates) {
            auto_mark(address, AU_LIBF);
        }

        ++result.restricted_scans;
        result.candidate_addresses += candidates.size();
    }

    ssize_t idaapi on_event(ssize_t event, va_list) noexcept override {
        if (applying_ && event == idb_event::idasgn_loaded && get_dbctx_id() == database_) {
            const int current = get_current_idasgn();
            const auto boundary = std::ranges::lower_bound(entries_, current, {}, &QueueEntry::index);
            if (restricted_ && boundary != entries_.end() && boundary->index == current) {
                loaded_ = &*boundary;
            } else if (!restricted_ && progress_due()) {
                const auto completed = static_cast<std::size_t>(boundary - entries_.begin());
                show_applying(completed);
            }
        }

        return 0;
    }

    std::vector<QueueEntry> entries_;
    const ssize_t database_;
    const bool restricted_;
    std::chrono::steady_clock::time_point last_update_{};
    const QueueEntry *loaded_ = nullptr;
    bool applying_ = false;
};

} // namespace

ApplicationResult apply_signatures(const ApplicationBatch &batch) {
    ApplicationResult result;
    if (batch.paths.empty()) {
        return result;
    }

    const auto total = batch.paths.size();
    const bool restricted = !batch.candidates.empty();
    const SignatureApplicationUi ui(restricted);
    ApplicationProgress progress(total, restricted);
    std::size_t attempted = 0;
    {
        const AnalysisState pause(false);
        for (const auto &signature : batch.paths) {
            if (user_cancelled()) {
                result.cancelled = true;
                break;
            }

            const auto cached = batch.candidates.find(signature);
            const auto candidates = cached != batch.candidates.end()
                                        ? std::span<const std::uint64_t>(cached->second)
                                        : std::span<const std::uint64_t>{};
            progress.queue(signature, candidates, result);
            progress.show_queuing(++attempted, total);
        }
    }

    result.unqueued = total - attempted;
    result.cancelled = result.cancelled || !progress.drain(result);
    result.completed = progress.completed();
    if (result.cancelled) {
        result.removed = progress.remove_pending();
    }

    return result;
}

} // namespace feeds
