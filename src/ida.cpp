#include "ida_bridge.hpp"
#include "platform.hpp"

#include <algorithm>
#include <stdexcept>
#include <unordered_map>

#include <ida.hpp>
#include <auto.hpp>
#include <funcs.hpp>
#include <idp.hpp>
#include <libfuncs.hpp>

namespace feeds {
namespace {
class CandidateCollector final : public event_listener_t {
public:
    CandidateCollector() : show_auto_(inf_show_auto()) {
        if (hook_event_listener(HT_IDP, this, nullptr)) {
            if (!show_auto_) {
                inf_set_show_auto(true);
            }
            collecting_ = inf_show_auto();
        }
    }

    ~CandidateCollector() override {
        unhook_event_listener(HT_IDP, this);
        if (!show_auto_ && inf_show_auto()) {
            inf_set_show_auto(false);
        }
    }

    std::vector<std::uint64_t> take_candidates() {
        if (!collecting_) {
            return {};
        }

        std::ranges::sort(addresses_);
        const auto duplicates = std::ranges::unique(addresses_);
        addresses_.erase(duplicates.begin(), duplicates.end());
        return std::move(addresses_);
    }

private:
    ssize_t idaapi on_event(ssize_t event, va_list) noexcept override {
        if (!collecting_ || event != processor_t::ev_adjust_libfunc_ea) {
            return 0;
        }

        auto_display_t current;
        // A FLIRT module can name several addresses. Save the scheduler
        // address that triggered the match, before offsets and hotpatch
        // adjustments turn it into one or more named addresses.
        if (get_auto_display(&current) && current.ea != BADADDR &&
            (current.type == AU_LIBF || current.type == AU_LBF2 || current.type == AU_LBF3) &&
            current.type == get_auto_state() && (addresses_.empty() || addresses_.back() != current.ea)) {
            if (addresses_.size() == max_probe_addresses) {
                collecting_ = false;
                return 0;
            }

            try {
                addresses_.push_back(current.ea);
            } catch (...) {
                addresses_.clear();
                collecting_ = false;
            }
        }
        return 0;
    }

    const bool show_auto_;
    bool collecting_ = false;
    std::vector<std::uint64_t> addresses_;
};

class MatchCollector final : public event_listener_t {
public:
    MatchCollector() {
        if (!hook_event_listener(HT_IDB, this, nullptr)) {
            throw std::runtime_error("Cannot register FLIRT match callback");
        }
    }
    ~MatchCollector() {
        unhook_event_listener(HT_IDB, this);
    }
    MatchCollector(const MatchCollector &) = delete;
    MatchCollector &operator=(const MatchCollector &) = delete;

    std::unordered_map<ea_t, std::string> names;
    bool failed = false;
    bool loaded = false;

private:
    ssize_t idaapi on_event(ssize_t event, va_list args) noexcept override {
        if (event == idb_event::idasgn_loaded) {
            loaded = true;
        }
        if (event == idb_event::idasgn_matched_ea) {
            const auto address = va_arg(args, ea_t);
            const auto *name = va_arg(args, const char *);
            try {
                names.insert_or_assign(address, name == nullptr ? "" : name);
            } catch (...) {
                failed = true;
            }
        }
        return 0;
    }
};
} // namespace

bool apply_signature(const fs::path &signature) {
    idasgn_header_t header{};
    qstring title;
    const auto name = path_text(signature);
    return get_idasgn_header_by_short_name(&header, &title, name.c_str()) &&
           (header.flags & LS_STARTUP) == 0 && plan_to_apply_idasgn(name.c_str()) != 0;
}

ProbeResult probe_signature(const fs::path &signature) {
    ProbeResult result;
    if (!auto_wait()) {
        result.error = "Initial auto-analysis interrupted";
        return result;
    }
    MatchCollector collector;
    CandidateCollector candidates;
    const int index = get_idasgn_qty();
    if (!apply_signature(signature)) {
        result.error = "IDA refused the signature";
        return result;
    }
    if (!auto_wait()) {
        result.error = "FLIRT analysis interrupted";
        return result;
    }
    if (!collector.loaded || calc_idasgn_state(index) != IDASGN_APPLIED) {
        result.error = "FLIRT did not apply this signature";
        return result;
    }
    const int modules = get_idasgn_desc(nullptr, nullptr, index);
    if (modules < 0 || collector.failed) {
        result.error = "FLIRT result unavailable";
        return result;
    }
    result.modules = modules;
    result.matches.reserve(collector.names.size());
    for (auto &[address, name] : collector.names) {
        result.matches.push_back({address, std::move(name)});
    }
    std::ranges::sort(result.matches, {}, &Match::address);
    if (!result.matches.empty() && get_idasgn_qty() == index + 1) {
        result.candidates = candidates.take_candidates();
    }
    return result;
}
} // namespace feeds
