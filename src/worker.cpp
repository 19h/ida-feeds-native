#include "ida_bridge.hpp"
#include "platform.hpp"
#include "rust.hpp"

#include <charconv>
#include <csignal>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string_view>
#include <thread>

#include <idalib.hpp>
#include <ida.hpp>
#include <auto.hpp>
#include <funcs.hpp>
#include <name.hpp>
#include <undo.hpp>

namespace {
using namespace feeds;
using namespace std::chrono_literals;

std::atomic_bool interrupted = false;
static_assert(std::atomic_bool::is_always_lock_free);

void on_interrupt(int) {
    interrupted.store(true, std::memory_order_relaxed);
}

struct Database {
    explicit Database(const char *snapshot) {
        const int code = open_database(snapshot, false);
        if (code != 0) {
            throw std::runtime_error("open_database failed with status " + std::to_string(code));
        }
    }
    ~Database() {
        close_database(false);
    }
    Database(const Database &) = delete;
    Database &operator=(const Database &) = delete;
};

class ProbeDatabase {
public:
    explicit ProbeDatabase(const char *snapshot)
        : snapshot_(snapshot), can_reuse_(!qgetenv("IDA_FEEDS_FRESH_PROBE")) {}

    void open() {
        if (database_) {
            return;
        }

        database_ = std::make_unique<Database>(snapshot_);
        if (!auto_wait()) {
            reset();
            throw std::runtime_error("Initial auto-analysis interrupted");
        }
        baseline_ = state();
    }

    ProbeResult run(const fs::path &path) {
        if (!can_reuse_) {
            auto result = probe_signature(path);
            reset();
            return result;
        }

        const auto label = "IDA Feeds isolated probe " + std::to_string(++checkpoint_sequence_);
        const bool checkpoint = create_checkpoint(label);

        auto result = probe_signature(path);

        if (!checkpoint || !restore_checkpoint(label)) {
            reset();
            can_reuse_ = false;
        }

        return result;
    }

    void reset() {
        database_.reset();
    }

private:
    struct State {
        int signatures;
        int current_signature;
        std::size_t functions;
        std::size_t names;

        bool operator==(const State &) const = default;
    };

    static State state() {
        return {get_idasgn_qty(), get_current_idasgn(), get_func_qty(), get_nlist_size()};
    }

    static bool create_checkpoint(const std::string &label) {
        bytevec_t record;
        record.pack_ds("ida-feeds:probe");
        record.pack_ds(label.c_str());
        return create_undo_point(record.begin(), record.size());
    }

    bool restore_checkpoint(const std::string &label) const {
        qstring actual_label;
        return get_undo_action_label(&actual_label) && actual_label == label.c_str() && perform_undo() &&
               auto_is_ok() && state() == baseline_;
    }

    const char *snapshot_;
    bool can_reuse_;
    std::size_t checkpoint_sequence_ = 0;
    std::unique_ptr<Database> database_;
    State baseline_{};
};

int probe_worker(const char *snapshot, const char *manifest, const char *result_path) {
    std::ifstream jobs(text_path(manifest));
    const auto results = text_path(result_path);
    if (!jobs || !feeds::fs::is_directory(results)) {
        throw std::runtime_error("Cannot open probe jobs or result directory");
    }
    if (!qsetenv("IDA_NO_HISTORY", "1")) {
        throw std::runtime_error("Cannot set IDA_NO_HISTORY");
    }
    if (const int code = init_library(); code != 0) {
        throw std::runtime_error("init_library failed with status " + std::to_string(code));
    }

    std::string path;
    std::size_t index = 0;
    bool published_ready = false;
    ProbeDatabase database(snapshot);

    while (jobs >> std::quoted(path)) {
        feeds::ProbeResult result;
        try {
            database.open();
            if (!published_ready) {
                std::ofstream ready(results / "ready");
                if (!ready) {
                    throw std::runtime_error("Cannot publish worker readiness");
                }
                published_ready = true;
            }
            result = database.run(text_path(path));
        } catch (const std::exception &error) {
            database.reset();
            result.error = error.what();
        }
        const auto pending = results / "pending";
        {
            std::ofstream output(pending);
            write_result(output, result, ProbeResultFormat::matches_and_candidates);
            output.close();
            if (!output) {
                throw std::runtime_error("Cannot flush probe result");
            }
        }
        feeds::fs::rename(pending, results / std::to_string(index++));
    }
    if (!jobs.eof()) {
        throw std::runtime_error("Invalid probe job list");
    }
    return 0;
}

int scan_command(const char *directory, std::stop_token stop) {
    const auto root = directory != nullptr ? text_path(directory) : default_signature_root();
    const auto catalog = scan_catalog(root, worker_count(), stop);
    if (stop.stop_requested()) {
        return 130;
    }

    for (const auto &entry : catalog.entries) {
        std::cout << std::quoted(path_text(entry.path)) << '\t' << entry.title << '\t' << entry.modules
                  << '\t' << unsigned(entry.version) << '\n';
    }
    std::cerr << catalog.entries.size() << " signatures, " << catalog.rejected << " rejected, "
              << catalog.unreadable << " traversal errors\n";
    return 0;
}

int probe_command(const char *program, const char *database, const char *source_path, std::string_view count,
                  std::stop_token stop) {
    unsigned jobs = 0;
    const auto [end, error] = std::from_chars(count.data(), count.data() + count.size(), jobs);
    if (error != std::errc{} || end != count.data() + count.size() || jobs < 1 || jobs > max_probe_workers) {
        throw std::runtime_error("JOBS must be an integer from 1 to " + std::to_string(max_probe_workers));
    }

    const auto source = fs::canonical(text_path(source_path));
    const auto input_db = fs::canonical(text_path(database));
    if (input_db.extension() != ".i64") {
        throw std::runtime_error("Probe requires a saved .i64 database");
    }

    std::vector<fs::path> signatures;
    if (fs::is_directory(source)) {
        const auto catalog = scan_catalog(source, worker_count(), stop);
        for (const auto &entry : catalog.entries) {
            if (!entry.startup) {
                signatures.push_back(entry.path);
            }
        }
    } else {
        signatures.push_back(source);
    }

    if (stop.stop_requested()) {
        return 130;
    }
    if (signatures.empty()) {
        throw std::runtime_error("No probeable signatures in " + path_text(source));
    }

    // IDALib opens only private copies of the packed input database.
    TempDirectory tmp;
    const auto snapshot = tmp.path() / "snapshot.i64";
    copy_snapshot(input_db, snapshot);

    ProbeBatch batch;
    probe_batch(fs::canonical(text_path(program)), snapshot, signatures, jobs, batch, stop);

    bool failed = false;
    for (std::size_t i = 0; i < signatures.size(); ++i) {
        std::cout << std::quoted(path_text(signatures[i])) << '\n';
        write_result(std::cout, batch.results[i]);
        failed |= !batch.results[i].error.empty();
    }
    return stop.stop_requested() ? 130 : failed ? 1 : 0;
}
} // namespace

static int worker_main(int argc, const char *const *argv) {
    using namespace std::string_view_literals;

    try {
        if (argc == 5 && argv[1] == "probe-worker"sv) {
            return probe_worker(argv[2], argv[3], argv[4]);
        }

        std::signal(SIGINT, on_interrupt);
        std::signal(SIGTERM, on_interrupt);
        std::stop_source cancellation;
        std::jthread monitor([&](std::stop_token stop) {
            while (!stop.stop_requested()) {
                if (interrupted.load(std::memory_order_relaxed)) {
                    cancellation.request_stop();
                    return;
                }
                std::this_thread::sleep_for(25ms);
            }
        });

        const auto stop = cancellation.get_token();
        if ((argc == 2 || argc == 3) && argv[1] == "scan"sv) {
            return scan_command(argc == 3 ? argv[2] : nullptr, stop);
        }
        if (argc == 5 && argv[1] == "probe"sv) {
            return probe_command(argv[0], argv[2], argv[3], argv[4], stop);
        }
        if (argc == 6 && argv[1] == "rust"sv) {
            const auto signature =
                generate_rust_signature({argv[2], argv[3], {}, text_path(argv[4]), text_path(argv[5])}, stop);
            std::cout << std::quoted(path_text(signature)) << '\n';
            return 0;
        }

        std::cerr << "Usage: ida-feeds-worker scan [DIRECTORY]\n"
                  << "       ida-feeds-worker probe DATABASE.i64 SIG_OR_DIRECTORY JOBS\n"
                  << "       ida-feeds-worker rust VERSION TARGET FLAIR_DIR OUTPUT_DIR\n";
        return 2;
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return interrupted.load(std::memory_order_relaxed) ? 130 : 1;
    }
}

#ifdef _WIN32
int wmain(int argc, wchar_t **argv) {
    std::vector<std::string> arguments;
    arguments.reserve(argc);
    for (int index = 0; index < argc; ++index) {
        arguments.push_back(path_text(fs::path(argv[index])));
    }

    std::vector<const char *> pointers;
    pointers.reserve(arguments.size());
    for (const auto &argument : arguments) {
        pointers.push_back(argument.c_str());
    }
    return worker_main(argc, pointers.data());
}
#else
int main(int argc, char **argv) {
    return worker_main(argc, argv);
}
#endif
