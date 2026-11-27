#include "ida_apply.hpp"
#include "ida_bridge.hpp"
#include "platform.hpp"

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <string_view>

#include <ida.hpp>
#include <auto.hpp>
#include <funcs.hpp>
#include <idp.hpp>
#include <kernwin.hpp>

namespace feeds {
namespace {

struct AnalysisPause {
    AnalysisPause() : was_enabled(enable_auto(false)) {}
    ~AnalysisPause() {
        enable_auto(was_enabled);
    }

    const bool was_enabled;
};

class SignatureLoadNoticeFilter final : private event_listener_t {
public:
    SignatureLoadNoticeFilter() : database_(get_dbctx_id()) {
        if (!hook_event_listener(HT_UI, this, nullptr)) {
            throw std::runtime_error("Cannot manage FLIRT loading notices");
        }
    }

private:
    ssize_t idaapi on_event(ssize_t event, va_list args) noexcept override {
        if (event != ui_mbox || !is_main_thread() || get_dbctx_id() != database_) {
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

    ssize_t database_;
    unsigned suppressed_depth_ = 0;
};

class ApplicationProgress final : private event_listener_t {
public:
    explicit ApplicationProgress(std::size_t total) {
        entries_.reserve(total);
        if (!hook_event_listener(HT_IDB, this, nullptr)) {
            throw std::runtime_error("Cannot monitor FLIRT application");
        }

        clr_cancelled();
        show_wait_box("Queuing signatures 0 / %zu...", total);
    }

    ~ApplicationProgress() override {
        unhook_event_listener(HT_IDB, this);
        hide_wait_box();
    }

    void track_new_entries(int from) {
        const int end = get_idasgn_qty();
        for (int index = from; index < end; ++index) {
            qstring name;
            if (get_idasgn_desc(&name, nullptr, index) >= 0 && !name.empty()) {
                entries_.push_back({index, std::move(name)});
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

    bool drain() {
        if (entries_.empty()) {
            return true;
        }

        const SignatureLoadNoticeFilter filter;
        applying_ = true;
        replace_wait_box("Applying signatures 0 / %zu...", entries_.size());
        const bool finished = !user_cancelled() && auto_wait();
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
    };

    ssize_t idaapi on_event(ssize_t event, va_list) noexcept override {
        if (applying_ && event == idb_event::idasgn_loaded) {
            const int current = get_current_idasgn();
            const auto boundary = std::ranges::lower_bound(entries_, current, {}, &QueueEntry::index);
            const auto completed = static_cast<std::size_t>(boundary - entries_.begin());
            replace_wait_box("Applying signatures %zu / %zu...", completed, entries_.size());
        }

        return 0;
    }

    std::vector<QueueEntry> entries_;
    std::chrono::steady_clock::time_point last_update_{};
    bool applying_ = false;
};

} // namespace

ApplicationResult apply_signatures(std::span<const fs::path> signatures) {
    ApplicationResult result;
    if (signatures.empty()) {
        return result;
    }

    ApplicationProgress progress(signatures.size());
    std::size_t attempted = 0;
    {
        const AnalysisPause pause;
        for (const auto &signature : signatures) {
            if (user_cancelled()) {
                result.cancelled = true;
                break;
            }

            const int first_new = get_idasgn_qty();
            if (!apply_signature(signature)) {
                ++result.refused;
                msg("IDA Feeds: refused %s\n", path_text(signature).c_str());
            }
            progress.track_new_entries(first_new);
            progress.show_queuing(++attempted, signatures.size());
        }
    }

    result.unqueued = signatures.size() - attempted;
    result.cancelled = result.cancelled || user_cancelled() || !progress.drain();
    result.completed = progress.completed();
    if (result.cancelled) {
        result.removed = progress.remove_pending();
    }

    return result;
}

} // namespace feeds
