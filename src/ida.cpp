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
    return result;
}
} // namespace feeds
