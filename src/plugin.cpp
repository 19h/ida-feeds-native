#include "catalog_model.hpp"
#include "ida_apply.hpp"
#include "platform.hpp"
#include "rust.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <memory>
#include <stdexcept>
#include <thread>
#include <unordered_map>

#include <ida.hpp>
#include <auto.hpp>
#include <diskio.hpp>
#include <funcs.hpp>
#include <idp.hpp>
#include <kernwin.hpp>
#include <loader.hpp>
#include <segment.hpp>
#include <libfuncs.hpp>

namespace feeds {
namespace {
const int module_anchor = 0;
constexpr auto catalog_columns = 6;
const int catalog_widths[catalog_columns] = {48 | CHCOL_PATH, 41, 9 | CHCOL_DEC, 10 | CHCOL_DEC,
                                             10 | CHCOL_DEC,  24};
const char *const catalog_headers[catalog_columns] = {"Signature",  "Library",   "Modules",
                                                      "Recognized", "Functions", "State"};

const int match_widths[] = {18 | CHCOL_HEX, 64 | CHCOL_FNAME};
const char *const match_headers[] = {"Address", "Function"};

class MatchView final : public chooser_t {
public:
    MatchView(std::string title, const std::vector<Match> &matches)
        : chooser_t(0, 2, match_widths, match_headers, title.c_str()), matches_(matches) {}

    size_t idaapi get_count() const override {
        return matches_.size();
    }
    ea_t idaapi get_ea(size_t n) const override {
        return matches_.at(n).address;
    }
    void idaapi get_row(qstrvec_t *out, int *, chooser_item_attrs_t *, size_t n) const override {
        const auto &match = matches_.at(n);
        (*out)[0].sprnt("%llX", static_cast<unsigned long long>(match.address));
        (*out)[1] = match.name.c_str();
    }

private:
    std::vector<Match> matches_;
};

enum class Operation { scan, probe, identify_rust, load_rust_targets, generate_rust };
enum class Command {
    open,
    probe,
    apply_cover,
    apply_probed,
    apply,
    apply_full,
    details,
    refresh,
    directory,
    matches_only,
    workers,
    rust,
    cancel
};

struct ActionDefinition {
    Command command;
    const char *name;
    const char *label;
    const char *shortcut = nullptr;
};

constexpr std::array actions{
    ActionDefinition{Command::open, "open", "Open IDA Feeds (Native)"},
    ActionDefinition{Command::probe, "probe", "Probe selected signatures", "Ctrl+P"},
    ActionDefinition{Command::apply_cover, "apply-cover", "Apply covering signatures"},
    ActionDefinition{Command::apply_probed, "apply-probed", "Apply probed matches (fast)"},
    ActionDefinition{Command::apply, "apply", "Apply selected signatures"},
    ActionDefinition{Command::apply_full, "apply-full", "Apply selected signatures (full scan)"},
    ActionDefinition{Command::details, "details", "Show probe details"},
    ActionDefinition{Command::refresh, "rescan", "Rescan signature directory"},
    ActionDefinition{Command::directory, "directory", "Set signature directory"},
    ActionDefinition{Command::matches_only, "matches", "Show only matches"},
    ActionDefinition{Command::workers, "workers", "Set probe concurrency"},
    ActionDefinition{Command::rust, "rust", "Generate Rust signature"},
    ActionDefinition{Command::cancel, "cancel", "Cancel background job"}};

constexpr bool is_apply_command(Command command) {
    return command == Command::apply_cover || command == Command::apply_probed || command == Command::apply ||
           command == Command::apply_full;
}

struct Job {
    explicit Job(Operation initial) : operation(initial) {}

    Operation operation;
    std::atomic_bool done{false};
    std::string error;
    fs::path root;
    Catalog catalog;
    RustIdentity identity;
    RustDistribution rust_distribution;
    std::vector<std::string> rust_versions;
    bool rust_index_refreshed = false;
    std::vector<fs::path> paths;
    ProbeBatch batch;
    DatabaseRevision revision{};
    std::vector<std::optional<SignatureStamp>> stamps;
    fs::path generated;
};

class DatabaseRevisionTracker final : private event_listener_t {
public:
    explicit DatabaseRevisionTracker(ssize_t database) : database_(database), undo_(*this) {
        if (!hook_event_listener(HT_IDB, this, nullptr) || !hook_event_listener(HT_IDP, &undo_, nullptr)) {
            throw std::runtime_error("Cannot track changes to the FLIRT probe snapshot");
        }
    }

    DatabaseRevision current() const {
        return {analysis_, inf_get_database_change_count()};
    }

    DatabaseRevision capture() {
        chunks_.clear();
        chunks_.reserve(get_fchunk_qty());

        const auto first = inf_get_min_ea();
        fchunk_info_t chunk;
        if (get_fchunk_info(&chunk, first) || get_next_fchunk_info(&chunk, first)) {
            do {
                chunks_.emplace(chunk.start_ea, chunk_state(chunk));
            } while (get_next_fchunk_info(&chunk, chunk.start_ea));
        }

        tracking_chunks_ = true;
        return current();
    }

    void invalidate() {
        if (get_dbctx_id() == database_) {
            ++analysis_;
            tracking_chunks_ = false;
        }
    }

private:
    struct ChunkState {
        ea_t end;
        uint64 flags;

        bool operator==(const ChunkState &) const = default;
    };

    static ChunkState chunk_state(const fchunk_info_t &chunk) {
        constexpr uint64 match_flags = FUNC_LIB | FUNC_THUNK | FUNC_TAIL | FUNC_NORET;
        return {chunk.end_ea, chunk.get_flags() & match_flags};
    }

    void check_function(ea_t address) {
        if (!tracking_chunks_ || get_dbctx_id() != database_) {
            return;
        }

        // IDA can emit function_updated for stack analysis and editor bookkeeping.
        // Invalidate only when the chunk's range or FLIRT-relevant flags changed.
        const auto saved = chunks_.find(address);
        fchunk_info_t chunk;
        if (saved == chunks_.end() || !get_fchunk_info(&chunk, address) ||
            chunk.start_ea != address || saved->second != chunk_state(chunk)) {
            invalidate();
        }
    }

    class UndoListener final : public event_listener_t {
    public:
        explicit UndoListener(DatabaseRevisionTracker &owner) : owner_(owner) {}

    private:
        ssize_t idaapi on_event(ssize_t event, va_list) noexcept override {
            if (event == processor_t::ev_ending_undo) {
                owner_.invalidate();
            }
            return 0;
        }

        DatabaseRevisionTracker &owner_;
    };

    ssize_t idaapi on_event(ssize_t event, va_list args) noexcept override {
        switch (event) {
        case idb_event::idasgn_loaded:
        case idb_event::renamed:
        case idb_event::ti_changed:
        case idb_event::make_code:
        case idb_event::make_data:
        case idb_event::destroyed_items:
        case idb_event::byte_patched:
        case idb_event::function_added:
        case idb_event::func_deleted:
        case idb_event::function_tail_appended:
        case idb_event::function_tail_deleted:
        case idb_event::function_tail_owner_changed:
        case idb_event::set_function_start:
        case idb_event::set_function_end:
        case idb_event::segment_added:
        case idb_event::segm_moved:
        case idb_event::segment_attrs_updated:
            invalidate();
            break;
        case idb_event::function_updated:
            check_function(va_arg(args, ea_t));
            break;
        }

        return 0;
    }

    ssize_t database_;
    std::uint64_t analysis_ = 0;
    std::unordered_map<ea_t, ChunkState> chunks_;
    bool tracking_chunks_ = false;
    UndoListener undo_;
};

class Session;
class CatalogView final : public chooser_multi_t {
public:
    CatalogView(Session &owner, const char *title);
    size_t idaapi get_count() const override;
    void idaapi get_row(qstrvec_t *, int *, chooser_item_attrs_t *, size_t) const override;
    cbres_t idaapi enter(sizevec_t *) override;
    cbres_t idaapi refresh(sizevec_t *) override;

private:
    Session &owner_;
};

class PopupAction final : public action_handler_t {
public:
    PopupAction(Session &owner, Command command) : owner_(owner), command_(command) {}

    int idaapi activate(action_activation_ctx_t *) override;
    action_state_t idaapi update(action_update_ctx_t *) override;

private:
    Session &owner_;
    Command command_;
};

class Session final : public plugmod_t, private event_listener_t {
public:
    Session()
        : root_(text_path(get_user_idadir()) / "sig"), db_(get_dbctx_id()),
          title_(db_ <= 0 ? "IDA Feeds (Native)" : "IDA Feeds (Native) [" + std::to_string(db_) + "]"),
          workers_(worker_count()), revision_(db_) {
        support_ = module_path(&module_anchor).parent_path() / "ida-feeds-support";
        if (!hook_event_listener(HT_UI, this)) {
            throw std::runtime_error("Cannot register IDA Feeds popup hook");
        }
    }

    ~Session() override {
        remove_event_listener(this);
        thread_.request_stop();

        if (timer_ != nullptr) {
            unregister_timer(timer_);
        }
        if (widget_ != nullptr) {
            close_widget(widget_, 0);
        }
        for (const auto &registered : registered_actions_) {
            unregister_action(registered.name.c_str());
        }

        if (thread_.joinable()) {
            thread_.join();
        }
    }

    bool idaapi run(size_t) override {
        try {
            open();
            return true;
        } catch (const std::exception &error) {
            msg("IDA Feeds: %s\n", error.what());
            return false;
        }
    }

    void register_actions() {
        registered_actions_.reserve(actions.size());
        const std::string prefix = db_ <= 0 ? "ida-feeds:" : "ida-feeds-" + std::to_string(db_) + ":";

        for (const auto &action : actions) {
            auto &registered = registered_actions_.emplace_back(RegisteredAction{
                prefix + action.name, action.command, std::make_unique<PopupAction>(*this, action.command)});
            auto desc = action_desc_t ACTION_DESC_LITERAL_PLUGMOD(registered.name.c_str(), action.label,
                                                                  registered.handler.get(), this,
                                                                  action.shortcut, nullptr, -1);

            if (!is_apply_command(action.command)) {
                desc.flags |= ADF_NO_UNDO;
            }
            if (!register_action(desc)) {
                const std::string name = registered.name;
                registered_actions_.pop_back();
                throw std::runtime_error("Cannot register action " + name);
            }
        }
    }

    std::size_t count() const {
        return std::max<std::size_t>(model_.visible_count(), 1);
    }

    void row(qstrvec_t *out, size_t n) const {
        const auto item = model_.row(n);
        if (!item) {
            (*out)[0] = path_text(root_).c_str();
            (*out)[5] = matches_only_ && !model_.empty() ? "No matching signatures" : status_.c_str();
            return;
        }

        (*out)[0] = item->label.c_str();
        (*out)[1] = item->signature.title.c_str();
        (*out)[2].sprnt("%u", item->signature.modules);

        if (item->probe != nullptr && item->probe->modules) {
            (*out)[3].sprnt("%d", *item->probe->modules);
            (*out)[4].sprnt("%zu", item->probe->matches.size());
        }

        if (item->applied != nullptr) {
            if (item->applied->applied) {
                (*out)[3].sprnt("%d", item->applied->modules);
            }
            (*out)[5] = item->applied->applied ? "Applied" : "Queued";
        } else if (item->signature.startup) {
            (*out)[5] = "Startup";
        } else if (item->probe != nullptr) {
            (*out)[5] = item->probe->error.empty() ? "Probed" : "Probe failed";
        } else {
            (*out)[5] = "Available";
        }
    }

    bool enabled(Command command, const sizevec_t &selection, TWidget *context = nullptr) const {
        if (applying_ || db_ != get_dbctx_id()) {
            return false;
        }
        if (command == Command::open) {
            return context == nullptr || get_widget_type(context) == BWN_SIGNS;
        }
        if (context != nullptr && context != widget_) {
            return false;
        }
        if (command == Command::cancel) {
            return job_ && !job_->done.load(std::memory_order_acquire);
        }
        if (command == Command::details) {
            const auto item = selection.size() == 1 ? model_.row(selection.front()) : std::nullopt;
            return item && item->probe != nullptr;
        }
        if (job_) {
            return false;
        }
        // IDA pauses the scheduler while dispatching a menu action. Use the
        // database setting to distinguish that pause from a user-disabled scheduler.
        if (is_apply_command(command) && !inf_is_auto_enabled()) {
            return false;
        }
        if (is_apply_command(command) || command == Command::probe) {
            return !selection.empty() && model_.visible_count() != 0 && auto_is_ok() && get_segm_qty() != 0;
        }
        return true;
    }

    void command(Command command, const sizevec_t &selection) {
        if (!enabled(command, selection)) {
            return;
        }
        try {
            switch (command) {
            case Command::open:
                open();
                break;
            case Command::refresh:
                scan(root_);
                break;
            case Command::directory: {
                qstring input(path_text(root_).c_str());
                if (ask_str(&input, HIST_DIR, "FLIRT signature directory")) {
                    std::error_code error;
                    auto candidate = fs::canonical(text_path(input.c_str()), error);
                    if (error || !fs::is_directory(candidate)) {
                        throw std::runtime_error("Invalid signature directory");
                    }
                    scan(std::move(candidate));
                }
                break;
            }
            case Command::workers: {
                sval_t count = workers_;
                if (ask_long(&count, "Parallel IDALib processes (1 to %u)", max_probe_workers)) {
                    if (count < 1 || count > static_cast<sval_t>(max_probe_workers)) {
                        throw std::runtime_error("Worker count must be from 1 to " +
                                                 std::to_string(max_probe_workers));
                    }
                    workers_ = static_cast<unsigned>(count);
                }
                break;
            }
            case Command::matches_only:
                matches_only_ = !matches_only_;
                for (const auto &registered : registered_actions_) {
                    if (registered.command == Command::matches_only) {
                        update_action_label(registered.name.c_str(),
                                            matches_only_ ? "Show all signatures" : "Show only matches");
                    }
                }
                model_.set_matches_only(matches_only_);
                refresh();
                break;
            case Command::cancel:
                thread_.request_stop();
                break;
            case Command::details:
                details(selection.front());
                break;
            case Command::probe:
                probe(model_.probe_selection({selection.begin(), selection.size()}, revision_.current()));
                break;
            case Command::apply_probed:
                apply(model_.application_batch({selection.begin(), selection.size()}, revision_.current(),
                                               ApplicationScope::probed_addresses));
                break;
            case Command::apply_cover:
                apply(model_.application_batch({selection.begin(), selection.size()}, revision_.current(),
                                               ApplicationScope::covering_signatures));
                break;
            case Command::apply:
                apply(model_.application_batch({selection.begin(), selection.size()}, revision_.current()));
                break;
            case Command::apply_full:
                apply(model_.application_batch({selection.begin(), selection.size()}, std::nullopt));
                break;
            case Command::rust:
                identify();
                break;
            }
        } catch (const std::exception &error) {
            msg("IDA Feeds: %s\n", error.what());
        }
    }

private:
    struct RegisteredAction {
        std::string name;
        Command command;
        std::unique_ptr<PopupAction> handler;
    };

    ssize_t idaapi on_event(ssize_t event, va_list args) noexcept override {
        try {
            if (event == ui_finish_populating_widget_popup && db_ == get_dbctx_id()) {
                auto *widget = va_arg(args, TWidget *);
                auto *popup = va_arg(args, TPopupMenu *);

                if (widget != nullptr && get_widget_type(widget) == BWN_SIGNS) {
                    for (const auto &registered : registered_actions_) {
                        if (registered.command == Command::open) {
                            attach_action_to_popup(widget, popup, registered.name.c_str());
                        }
                    }
                }
            } else if (event == ui_widget_invisible && va_arg(args, TWidget *) == widget_) {
                widget_ = nullptr;
            }
        } catch (const std::exception &error) {
            msg("IDA Feeds: %s\n", error.what());
        }
        return 0;
    }

    static int idaapi on_timer(void *data) noexcept {
        auto &self = *static_cast<Session *>(data);
        try {
            self.poll();
        } catch (const std::exception &error) {
            msg("IDA Feeds: %s\n", error.what());
        }
        return 250;
    }

    void open() {
        if (widget_ != nullptr) {
            activate_widget(widget_, true);
            return;
        }
        if (timer_ == nullptr) {
            timer_ = register_timer(250, on_timer, this);
        }
        if (timer_ == nullptr) {
            throw std::runtime_error("Cannot start GUI timer");
        }
        (new CatalogView(*this, title_.c_str()))->choose();
        widget_ = find_widget(title_.c_str());
        if (widget_ == nullptr) {
            throw std::runtime_error("Cannot open the IDA Feeds chooser");
        }

        for (const auto &registered : registered_actions_) {
            if (registered.command != Command::open) {
                attach_action_to_popup(widget_, nullptr, registered.name.c_str());
            }
        }

        if (!job_ && model_.empty()) {
            scan(root_);
        }
    }

    template <class Work> void start(std::shared_ptr<Job> job, Work work) {
        thread_ = std::jthread([job, work = std::move(work)](std::stop_token stop) {
            try {
                work(*job, stop);
                if (stop.stop_requested()) {
                    job->error = "Cancelled";
                }
            } catch (const std::exception &error) {
                job->error = error.what();
            }
            job->done.store(true, std::memory_order_release);
        });
        job_ = std::move(job);
    }

    void scan(fs::path root) {
        const auto count = workers_;
        auto job = std::make_shared<Job>(Operation::scan);
        job->root = std::move(root);

        start(job, [count](Job &result, std::stop_token stop) {
            result.catalog = scan_catalog(result.root, count, stop);
        });
        status_ = "Scanning";
        refresh();
    }

    void identify() {
        if (identity_ && std::chrono::steady_clock::now() < rust_index_refresh_) {
            select_rust_version(*identity_);
            return;
        }

        qstring input_path;
        getinf_str(&input_path, INF_INPUT_FILE_PATH);
        const auto binary = text_path(input_path.c_str());
        const auto tags = support_ / "rust-git-tags.json";
        auto job = std::make_shared<Job>(Operation::identify_rust);

        start(job, [binary, tags, identity = identity_, needs_fallback = rust_versions_.empty()](
                       Job &result, std::stop_token stop) {
            result.identity = identity ? *identity : identify_rust(binary, tags, stop);
            if (stop.stop_requested()) {
                return;
            }

            result.rust_versions = fetch_rust_manifest_index(stop);
            result.rust_index_refreshed = !result.rust_versions.empty();
            if (!result.rust_index_refreshed && needs_fallback) {
                result.rust_versions = rust_releases(tags);
            }
        });
    }

    void probe(ProbeSelection selection) {
        const auto pending = selection.paths.size();
        const auto selected = pending + selection.reused + selection.already_applied +
                              selection.already_queued + selection.startup;
        msg("IDA Feeds: %zu selected, %zu to probe, %zu cached, %zu already applied, %zu already queued, "
            "%zu startup\n",
            selected, pending, selection.reused, selection.already_applied, selection.already_queued,
            selection.startup);

        if (selection.paths.empty()) {
            return;
        }
        const auto worker = executable_path(support_ / "ida-feeds-worker");
        if (!fs::is_regular_file(worker)) {
            throw std::runtime_error("Missing IDALib worker: " + path_text(worker));
        }
        prepare_bundled_executable(worker);

        auto temp = std::make_shared<TempDirectory>();
        const auto snapshot = temp->path() / "snapshot.i64";
        const auto revision = revision_.capture();
        if (!save_database(path_text(snapshot).c_str(), DBFL_TEMP)) {
            throw std::runtime_error("IDA could not save a probe snapshot");
        }
        auto job = std::make_shared<Job>(Operation::probe);
        job->revision = revision;
        job->paths = std::move(selection.paths);
        const auto count = workers_;
        const auto runtime = text_path(idadir(nullptr));
        printed_progress_ = 0;
        msg("IDA Feeds: probing with up to %u IDALib processes\n", count);
        start(job, [worker, temp, snapshot, count, runtime](Job &result, std::stop_token stop) {
            result.stamps.reserve(result.paths.size());
            for (const auto &path : result.paths) {
                result.stamps.push_back(signature_stamp(path));
            }

            probe_batch(worker, snapshot, result.paths, count, result.batch, stop, runtime);
        });
    }

    void apply(const ApplicationBatch &batch) {
        if (batch.paths.empty()) {
            msg("IDA Feeds: no signatures to apply, %zu cached misses, %zu without current probe addresses\n",
                batch.skipped_no_match, batch.skipped_without_addresses);
            if (batch.skipped_without_addresses != 0) {
                info("No selected signatures have current probe addresses.\n"
                     "Probe the selection again or use Apply selected signatures (full scan).");
            }
            return;
        }

        struct ApplicationGuard {
            bool &active;
            ~ApplicationGuard() {
                active = false;
            }
        } guard{applying_};

        applying_ = true;
        revision_.invalidate();
        msg("IDA Feeds: applying %zu signatures\n", batch.paths.size());
        if (batch.covered_probe_claims != 0) {
            msg("IDA Feeds: %zu signatures cover %zu distinct probe matches, omitted %zu alternatives\n",
                batch.paths.size(), batch.covered_probe_claims, batch.skipped_redundant);
        }
        const auto result = apply_signatures(batch);
        msg("IDA Feeds: processed %zu, refused %zu, skipped %zu cached misses\n", result.completed,
            result.refused, batch.skipped_no_match);
        if (result.restricted_scans != 0) {
            msg("IDA Feeds: used %zu probe addresses across %zu FLIRT passes\n", result.candidate_addresses,
                result.restricted_scans);
        }
        if (batch.skipped_without_addresses != 0) {
            msg("IDA Feeds: skipped %zu signatures without current probe addresses\n",
                batch.skipped_without_addresses);
        }
        if (result.cancelled) {
            msg("IDA Feeds: application cancelled, removed %zu pending signatures, left %zu unqueued\n",
                result.removed, result.unqueued);
        }
        // The signatures bit fits in the low word. Shifting that word avoids the SDK's
        // out-of-line 128-bit shift on MSVC.
        static_assert(BWN_SIGNS >= 0 && BWN_SIGNS < 64);
        const builtin_widgets_mask_t signatures_mask{uint64{1} << BWN_SIGNS};
        mark_builtin_widgets(signatures_mask);
        update_applied();
    }

    void details(size_t index) {
        const auto item = model_.row(index);
        if (!item || item->probe == nullptr) {
            return;
        }

        const auto &entry = item->signature;
        const auto &result = *item->probe;
        if (!result.error.empty()) {
            info("Probe failed for %s\n%s", path_text(entry.path).c_str(), result.error.c_str());
        } else if (result.matches.empty()) {
            info("%s\n%d recognized modules, no function addresses reported", path_text(entry.path).c_str(),
                 result.modules.value_or(0));
        } else {
            const auto title = "FLIRT matches: " + path_text(entry.path.filename());
            (new MatchView(title, result.matches))->choose();
        }
    }

    std::string guess_target() const {
        const bool arm = PH.id == PLFM_ARM;
        const bool x86 = PH.id == PLFM_386;
        const bool wide = inf_is_64bit();
        if (inf_get_filetype() == f_MACHO && wide) {
            if (arm) {
                return "aarch64-apple-darwin";
            }
            if (x86) {
                return "x86_64-apple-darwin";
            }
        }
        if (inf_get_filetype() == f_ELF) {
            if (arm && wide) {
                return "aarch64-unknown-linux-gnu";
            }
            if (x86) {
                return wide ? "x86_64-unknown-linux-gnu" : "i686-unknown-linux-gnu";
            }
        }
        if (inf_get_filetype() == f_PE) {
            if (arm && wide) {
                return "aarch64-pc-windows-msvc";
            }
            if (x86) {
                return wide ? "x86_64-pc-windows-msvc" : "i686-pc-windows-msvc";
            }
        }
        return {};
    }

    void select_rust_version(const RustIdentity &identity, const char *previous = nullptr) {
        constexpr char form[] =
            "BUTTON YES Next\n"
            "Generate Rust signature\n\n\n"
            "<Rust version or channel:b:24:32::>\n";

        qstrvec_t release_choices;
        qstring version(previous != nullptr ? previous : identity.version.c_str());
        auto first = rust_versions_.begin();
        if (first != rust_versions_.end() && !first->empty() && first->front() >= '0' && first->front() <= '9') {
            release_choices.emplace_back(first->c_str());
            if (version.empty()) {
                version = first->c_str();
            }
            ++first;
        }
        release_choices.emplace_back("nightly");
        release_choices.emplace_back("beta");
        for (; first != rust_versions_.end(); ++first) {
            release_choices.emplace_back(first->c_str());
        }
        if (ask_form(form, &release_choices, &version) != ASKBTN_YES) {
            return;
        }

        auto job = std::make_shared<Job>(Operation::load_rust_targets);
        msg("IDA Feeds: loading targets for Rust %s\n", version.c_str());
        start(job, [version = std::string(version.c_str())](Job &result, std::stop_token stop) {
            result.rust_distribution = fetch_rust_distribution(version, stop);
        });
    }

    void select_rust_target(const RustIdentity &identity, RustDistribution distribution) {
        if (distribution.archives.empty()) {
            msg("IDA Feeds: Rust %s publishes no rust-std archives supported by FLAIR\n",
                distribution.version.c_str());
            return;
        }

        const auto form = "BUTTON YES Generate\nBUTTON NO Back\n"
                          "Generate Rust signature\n\n\nRust " +
                          distribution.version + "\n\n<Rust target triple:b:0:75::>\n";

        const auto guessed = guess_target();
        qstrvec_t target_choices;
        target_choices.emplace_back("Select a target");
        int target_index = 0;
        for (const auto &archive : distribution.archives) {
            if (archive.target == guessed) {
                target_index = static_cast<int>(target_choices.size());
            }
            target_choices.emplace_back(archive.target.c_str());
        }

        do {
            const auto choice = ask_form(form.c_str(), &target_choices, &target_index);
            if (choice == ASKBTN_NO) {
                select_rust_version(identity, distribution.version.c_str());
                return;
            }
            if (choice != ASKBTN_YES) {
                return;
            }
            if (target_index <= 0) {
                warning("Select a Rust target triple.");
            }
        } while (target_index <= 0);

        const auto &target = target_choices[target_index];
        qstring custom_flair;
        const auto flair = qgetenv("IDA_FEEDS_FLAIR", &custom_flair)
                               ? text_path(custom_flair.c_str())
                               : text_path(idadir(nullptr)) / "tools" / "flair";
        auto job = std::make_shared<Job>(Operation::generate_rust);
        RustRequest request{distribution.version, target.c_str(), identity.commit, flair, root_ / "rust"};
        msg("IDA Feeds: generating Rust %s for %s\n", request.version.c_str(), request.target.c_str());
        start(job, [request = std::move(request), distribution = std::move(distribution)](
                       Job &result, std::stop_token stop) {
            result.generated = generate_rust_signature(request, distribution, stop);
        });
    }

    void poll() {
        if (applying_ || db_ != get_dbctx_id()) {
            return;
        }

        if (job_ && job_->operation == Operation::probe) {
            const auto completed = job_->batch.completed.load(std::memory_order_relaxed);
            if (completed >= printed_progress_ + 25) {
                printed_progress_ = completed;
                msg("IDA Feeds: processed %zu/%zu signatures\n", completed, job_->paths.size());
            }
        }

        if (job_ && job_->done.load(std::memory_order_acquire)) {
            auto finished = std::move(job_);
            complete(*finished);
            refresh();
        }

        if (widget_ != nullptr && ++ticks_ % 4 == 0) {
            update_applied();
        }
    }

    void complete(Job &finished) {
        if (finished.operation == Operation::probe &&
            finished.batch.results.size() == finished.paths.size()) {
            complete_probe(finished);
        }

        if (!finished.error.empty()) {
            status_ = finished.error;
            msg("IDA Feeds: %s\n", status_.c_str());
            return;
        }

        switch (finished.operation) {
        case Operation::scan: {
            const auto count = finished.catalog.entries.size();
            const auto rejected = finished.catalog.rejected;
            const auto unreadable = finished.catalog.unreadable;

            model_.replace(std::move(finished.catalog), finished.root);
            root_ = std::move(finished.root);
            status_ = "No signatures";
            msg("IDA Feeds: %zu signatures, %zu rejected headers, %zu traversal errors in %s\n", count,
                rejected, unreadable, path_text(root_).c_str());
            break;
        }
        case Operation::probe:
            break;
        case Operation::identify_rust:
            identity_ = std::move(finished.identity);
            if (!finished.rust_versions.empty()) {
                rust_versions_ = std::move(finished.rust_versions);
            }
            rust_index_refresh_ = std::chrono::steady_clock::now() +
                                  (finished.rust_index_refreshed ? std::chrono::minutes(10) : std::chrono::minutes(1));
            if (widget_ != nullptr) {
                select_rust_version(*identity_);
            }
            break;
        case Operation::load_rust_targets:
            if (widget_ != nullptr && identity_) {
                select_rust_target(*identity_, std::move(finished.rust_distribution));
            }
            break;
        case Operation::generate_rust:
            msg("IDA Feeds: generated %s\n", path_text(finished.generated).c_str());
            scan(root_);
            break;
        }
    }

    void complete_probe(Job &finished) {
        std::size_t matched = 0;
        std::size_t failures = 0;
        std::size_t cancelled = 0;

        for (std::size_t i = 0; i < finished.paths.size(); ++i) {
            auto &result = finished.batch.results[i];
            if (result.error == "Cancelled") {
                ++cancelled;
                continue;
            }

            if (!result.error.empty()) {
                ++failures;
            } else if (result.modules.value_or(0) > 0 || !result.matches.empty()) {
                ++matched;
            }
            model_.record_probe(std::move(finished.paths[i]), std::move(result), finished.revision,
                                finished.stamps[i]);
        }

        model_.rebuild_visible();
        const auto unmatched = finished.paths.size() - matched - failures - cancelled;
        msg("IDA Feeds: probe finished, %zu with matches, %zu with no matches, %zu failed, %zu cancelled\n",
            matched, unmatched, failures, cancelled);
    }

    void update_applied() {
        AppliedSignatures current;
        const int count = get_idasgn_qty();
        for (int i = 0; i < count; ++i) {
            qstring name;
            const auto modules = get_idasgn_desc(&name, nullptr, i);
            if (modules < 0 || name.empty()) {
                continue;
            }
            auto path = text_path(name.c_str());
            if (!path.is_absolute()) {
                qstring resolved;
                if (!get_idasgn_path_by_short_name(&resolved, name.c_str())) {
                    continue;
                }
                path = text_path(resolved.c_str());
            }
            std::error_code error;
            auto canonical = fs::canonical(path, error);
            if (!error) {
                const bool applied = calc_idasgn_state(i) == IDASGN_APPLIED;
                current.insert_or_assign(std::move(canonical), AppliedSignature{applied, modules});
            }
        }

        if (model_.set_applied(std::move(current))) {
            refresh();
        }
    }

    void refresh() const {
        if (widget_ != nullptr) {
            refresh_chooser(title_.c_str());
        }
    }

    friend class CatalogView;
    fs::path root_;
    fs::path support_;
    ssize_t db_;
    std::string title_;
    unsigned workers_;
    DatabaseRevisionTracker revision_;
    CatalogModel model_;
    bool applying_ = false;
    std::optional<RustIdentity> identity_;
    std::vector<std::string> rust_versions_;
    std::chrono::steady_clock::time_point rust_index_refresh_{};
    std::vector<RegisteredAction> registered_actions_;
    std::string status_ = "Scanning";
    std::shared_ptr<Job> job_;
    std::jthread thread_;
    TWidget *widget_ = nullptr;
    qtimer_t timer_ = nullptr;
    std::size_t printed_progress_ = 0;
    unsigned ticks_ = 0;
    bool matches_only_ = false;
};

CatalogView::CatalogView(Session &owner, const char *title)
    : chooser_multi_t(CH_CAN_REFRESH | CH_QFTYP_NORMAL, catalog_columns, catalog_widths, catalog_headers,
                      title),
      owner_(owner) {}
size_t idaapi CatalogView::get_count() const {
    return owner_.count();
}
void idaapi CatalogView::get_row(qstrvec_t *out, int *, chooser_item_attrs_t *, size_t n) const {
    owner_.row(out, n);
}
chooser_base_t::cbres_t idaapi CatalogView::enter(sizevec_t *selection) {
    owner_.command(Command::details, *selection);
    return NOTHING_CHANGED;
}
chooser_base_t::cbres_t idaapi CatalogView::refresh(sizevec_t *) {
    return ALL_CHANGED;
}

int idaapi PopupAction::activate(action_activation_ctx_t *context) {
    if (!owner_.enabled(command_, context->chooser_selection, context->widget)) {
        return 0;
    }

    owner_.command(command_, context->chooser_selection);
    return 1;
}

action_state_t idaapi PopupAction::update(action_update_ctx_t *context) {
    return owner_.enabled(command_, context->chooser_selection, context->widget) ? AST_ENABLE : AST_DISABLE;
}

plugmod_t *idaapi initialize() {
    if (!is_idaq()) {
        return nullptr;
    }
    try {
        auto session = std::make_unique<Session>();
        session->register_actions();
        return session.release();
    } catch (const std::exception &error) {
        msg("IDA Feeds: %s\n", error.what());
        return nullptr;
    }
}
} // namespace
} // namespace feeds

#ifdef _WIN32
__declspec(dllexport)
#else
__attribute__((visibility("default")))
#endif
plugin_t PLUGIN = {
    IDP_INTERFACE_VERSION,
    PLUGIN_MULTI | PLUGIN_FIX,
    feeds::initialize,
    nullptr,
    nullptr,
    "Native FLIRT signature catalog, isolated probing, application and Rust generation",
    nullptr,
    "IDA Feeds (Native)",
    "Ctrl-Shift-F9",
};
