#include "probe.hpp"
#include "platform.hpp"

#include <algorithm>
#include <fstream>
#include <iomanip>
#include <stdexcept>
#include <thread>

namespace feeds {
void write_result(std::ostream &output, const ProbeResult &result, ProbeResultFormat format) {
    output << result.modules.value_or(-1) << ' ' << std::quoted(result.error) << ' ' << result.matches.size()
           << '\n';

    for (const auto &match : result.matches) {
        output << match.address << ' ' << std::quoted(match.name) << '\n';
    }

    if (format == ProbeResultFormat::matches_and_candidates) {
        output << result.candidates.size() << '\n';
        for (const auto address : result.candidates) {
            output << address << '\n';
        }
    }

    if (!output) {
        throw std::runtime_error("Cannot write probe result");
    }
}

ProbeResult read_result(std::istream &input, ProbeResultFormat format) {
    ProbeResult result;
    int modules;
    std::size_t count;

    if (!(input >> modules >> std::quoted(result.error) >> count) || modules < -1 ||
        count > max_probe_addresses) {
        throw std::runtime_error("Invalid probe result");
    }

    if (modules >= 0) {
        result.modules = modules;
    }

    result.matches.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        Match match;
        if (!(input >> match.address >> std::quoted(match.name))) {
            throw std::runtime_error("Truncated probe result");
        }

        result.matches.push_back(std::move(match));
    }

    if (format == ProbeResultFormat::matches_and_candidates) {
        input >> std::ws;
        if (input.eof()) {
            return result;
        }

        if (!(input >> count) || count > max_probe_addresses) {
            throw std::runtime_error("Invalid probe candidate count");
        }

        result.candidates.resize(count);
        for (auto &address : result.candidates) {
            if (!(input >> address)) {
                throw std::runtime_error("Truncated probe candidates");
            }
        }
        if (!std::ranges::is_sorted(result.candidates)) {
            throw std::runtime_error("Unsorted probe candidates");
        }
    }

    return result;
}

namespace {

struct WorkerExit {
    bool ready;
    std::string error;
};

WorkerExit run_worker(const fs::path &worker, const fs::path &snapshot, std::span<const fs::path> files,
                      std::span<const std::size_t> indices, ProbeBatch &batch, std::size_t &completed,
                      std::stop_token stop, const fs::path &runtime) {
    TempDirectory tmp(snapshot.parent_path());
    const auto db = tmp.path() / snapshot.filename();
    const auto manifest = tmp.path() / "jobs";
    const auto results = tmp.path() / "results";
    const auto log = tmp.path() / "worker.log";
    const auto first = completed;

    copy_snapshot(snapshot, db);
    fs::create_directory(results);

    {
        std::ofstream output(manifest);
        for (auto index : indices.subspan(first)) {
            output << std::quoted(path_text(files[index])) << '\n';
        }
        output.close();
        if (!output) {
            throw std::runtime_error("Cannot write probe jobs");
        }
    }

    const std::vector<std::string> args{path_text(worker), "probe-worker", path_text(db), path_text(manifest),
                                        path_text(results)};

    auto consume = [&] {
        const auto before = completed;
        while (completed < indices.size()) {
            const auto path = results / std::to_string(completed - first);
            if (!fs::exists(path)) {
                break;
            }

            std::ifstream input(path);
            batch.results[indices[completed]] = read_result(input, ProbeResultFormat::matches_and_candidates);
            batch.completed.fetch_add(1, std::memory_order_relaxed);
            ++completed;
        }
        return before != completed;
    };

    std::string failure;
    try {
        const int status = run_process(args, log, stop, std::chrono::minutes(10), consume, runtime);
        if (status != 0) {
            throw std::runtime_error("IDALib worker exited with status " + std::to_string(status));
        }
    } catch (const std::exception &error) {
        failure = error.what();
        if (!stop.stop_requested()) {
            const auto detail = tail(log);
            if (!detail.empty()) {
                failure += ": " + detail;
            }
        }
    }

    consume();
    if (failure.empty() && completed != indices.size()) {
        failure = "IDALib worker returned incomplete results";
    }

    return {fs::exists(results / "ready"), std::move(failure)};
}

void probe_lane(const fs::path &worker, const fs::path &snapshot, std::span<const fs::path> files,
                std::span<const std::size_t> indices, ProbeBatch &batch, std::stop_token stop,
                const fs::path &runtime) {
    std::size_t completed = 0;
    std::string failure;

    const auto record_failure = [&] {
        batch.results[indices[completed]].error = failure;
        batch.completed.fetch_add(1, std::memory_order_relaxed);
        ++completed;
    };

    try {
        while (completed < indices.size() && !stop.stop_requested()) {
            auto outcome = run_worker(worker, snapshot, files, indices, batch, completed, stop, runtime);
            failure = std::move(outcome.error);

            if (completed == indices.size() || stop.stop_requested() || !outcome.ready) {
                break;
            }

            // A worker that reached the database failed while processing the
            // next item. Start the rest in a fresh process and snapshot.
            record_failure();
        }
    } catch (const std::exception &error) {
        failure = error.what();
    }

    if (stop.stop_requested()) {
        failure = "Cancelled";
    }
    while (completed < indices.size()) {
        record_failure();
    }
}

} // namespace

void probe_batch(const fs::path &worker, const fs::path &snapshot, std::span<const fs::path> files,
                 unsigned concurrency, ProbeBatch &batch, std::stop_token stop, const fs::path &runtime) {
    batch.results.resize(files.size());
    const auto count = std::min<std::size_t>(std::clamp(concurrency, 1U, max_probe_workers), files.size());
    std::vector<std::vector<std::size_t>> lanes(count);
    for (std::size_t index = 0; index < files.size(); ++index) {
        lanes[index % count].push_back(index);
    }

    std::vector<std::jthread> threads;
    for (const auto &lane : lanes) {
        threads.emplace_back([&, indices = std::span(lane)] {
            probe_lane(worker, snapshot, files, indices, batch, stop, runtime);
        });
    }
}
} // namespace feeds
