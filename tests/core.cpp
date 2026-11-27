#include "catalog.hpp"
#include "catalog_model.hpp"
#include "platform.hpp"
#include "probe.hpp"
#include "probe_coverage.hpp"
#include "rust.hpp"

#include <algorithm>
#include <array>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <thread>

namespace {
using namespace feeds;
using namespace std::chrono_literals;

void require(bool passed, const char *message) {
    if (!passed) {
        throw std::runtime_error(message);
    }
}

void write_file(const fs::path &path, const std::string &data) {
    std::ofstream output(path, std::ios::binary);
    output.write(data.data(), data.size());
    output.close();
    require(bool(output), "Could not write test fixture");
}

void write_signature(const fs::path &path, unsigned version, unsigned title_offset, bool startup) {
    std::string header(60, '\0');
    header.replace(0, 6, "IDASGN");
    header[6] = static_cast<char>(version);
    header[7] = 13;
    header[8] = 0x20;
    header[16] = startup;
    header[18] = 3;
    header[34] = 7;
    header[37] = 4;
    header[38] = 1;
    header.replace(title_offset, 7, "Fixture");

    write_file(path, header);
}

void test_catalog(const fs::path &root) {
    constexpr std::array<unsigned, 8> offsets{35, 37, 41, 41, 43, 43, 45, 46};
    const auto nested = root / "nested";
    fs::create_directories(nested);

    for (std::size_t i = 0; i < offsets.size(); ++i) {
        const auto version = unsigned(i) + 4;
        const auto file = nested / (std::to_string(version) + ".SIG");
        write_signature(file, version, offsets[i], version == 11);

        const auto info = read_signature(file);
        require(info && info->version == version && info->title == "Fixture", "Incorrect version/title");
        require(info->processor == 13 && info->formats == 0x20, "Incorrect metadata");
        require(info->modules == (version < 6 ? 3 : 260), "Incorrect module count");
        require(info->startup == (version == 11), "Incorrect startup flag");
    }

    write_file(root / "bad.sig", "IDASGN");
    write_file(root / "ignore.txt", {});
    std::error_code symlink_error;
    fs::create_directory_symlink(root, nested / "cycle", symlink_error);
#ifndef _WIN32
    require(!symlink_error, "Cannot create directory symlink");
#endif
    fs::create_symlink(nested / "10.SIG", nested / "duplicate.sig", symlink_error);
#ifndef _WIN32
    require(!symlink_error, "Cannot create signature alias");
#endif
    const auto serial = scan_catalog(root, 1);
    const auto parallel = scan_catalog(root, 8);

    require(serial.entries.size() == 8 && serial.rejected == 1 && serial.unreadable == 0,
            "Catalog failed to handle cycle, alias, or malformed file");
    require(parallel.entries.size() == serial.entries.size() && parallel.rejected == 1,
            "Parallel catalog differs from serial catalog");
    require(std::ranges::equal(serial.entries, parallel.entries, {}, &Signature::path, &Signature::path),
            "Parallel catalog order is unstable");
}

void test_result_protocol() {
    const ProbeResult original{3, {{0x123456789, "spaces \"quotes\" and\nnewline"}}, "", {0x1000, 0x2000}};
    std::stringstream stream;
    write_result(stream, original, ProbeResultFormat::matches_and_candidates);
    const auto copy = read_result(stream, ProbeResultFormat::matches_and_candidates);

    require(copy.modules == original.modules && copy.error.empty() && copy.matches.size() == 1,
            "Probe result round trip failed");
    require(copy.matches[0].address == original.matches[0].address &&
                copy.matches[0].name == original.matches[0].name,
            "Probe match round trip failed");
    require(copy.candidates == original.candidates, "Probe candidates round trip failed");

    std::stringstream legacy;
    write_result(legacy, original);
    const auto legacy_copy = read_result(legacy, ProbeResultFormat::matches_and_candidates);
    require(legacy_copy.modules == original.modules && legacy_copy.matches.size() == 1 &&
                legacy_copy.candidates.empty(),
            "Legacy probe results must stay available for full scans");
}

void test_application_batch(const fs::path &root) {
    const auto miss = root / "miss.sig";
    const auto stale = root / "stale.sig";
    const auto changed = root / "changed.sig";
    const auto matched = root / "matched.sig";
    const auto failed = root / "failed.sig";
    const auto unprobed = root / "unprobed.sig";
    const auto applied = root / "applied.sig";
    const auto queued = root / "queued.sig";
    const auto startup = root / "startup.sig";
    const std::array files{miss, stale, changed, matched, failed, unprobed, applied, queued, startup};
    const std::array<std::size_t, 9> selection{0, 1, 2, 3, 4, 5, 6, 7, 8};
    const DatabaseRevision revision{2, 1};

    Catalog catalog;
    for (const auto &path : files) {
        write_file(path, "signature");
        catalog.entries.push_back({path, {}, 0, 0, 0, 0, path == startup});
    }

    CatalogModel model;
    model.replace(std::move(catalog), root);
    model.record_probe(miss, {0, {}, {}}, revision, signature_stamp(miss));
    model.record_probe(stale, {0, {}, {}}, {1, 1}, signature_stamp(stale));
    model.record_probe(changed, {0, {}, {}}, revision, signature_stamp(changed));
    model.record_probe(matched, {0, {{0x100, "match"}}, {}, {0x80}}, revision, signature_stamp(matched));
    model.record_probe(failed, {0, {}, "Probe failed"}, revision, signature_stamp(failed));
    model.set_applied({{applied, {true, 0}}, {queued, {false, 0}}});
    write_file(changed, "updated signature");

    const auto warm_probe = model.probe_selection(selection, revision);
    require(warm_probe.reused == 2 && warm_probe.paths == std::vector{stale, changed, failed, unprobed},
            "Repeated probes must reuse current results and retry stale or failed selections");
    require(warm_probe.already_applied == 1 && warm_probe.already_queued == 1 && warm_probe.startup == 1,
            "Probe selection must account for applied, queued, and startup signatures separately");

    const auto cached = model.application_batch(selection, revision);
    const std::vector expected_cached{stale, changed, matched, failed, unprobed};
    require(cached.skipped_no_match == 1 && cached.paths == expected_cached && cached.candidates.empty(),
            "Cached apply must skip only successful, current, unchanged zero-match probes");

    const auto fast = model.application_batch(selection, revision, ApplicationScope::probed_addresses);
    require(fast.paths == std::vector{matched} && fast.skipped_no_match == 1 &&
                fast.skipped_without_addresses == 4 &&
                fast.candidates.at(matched) == std::vector<std::uint64_t>{0x80},
            "Fast apply must use current module starts and omit missing, stale or failed probe results");

    const auto full = model.application_batch(selection, std::nullopt);
    const std::vector expected_full{miss, stale, changed, matched, failed, unprobed};
    require(full.skipped_no_match == 0 && full.paths == expected_full,
            "Full apply must bypass the probe cache and preserve selection order");

    const auto changed_database = model.application_batch(selection, DatabaseRevision{2, 2});
    require(changed_database.skipped_no_match == 0 && changed_database.paths == expected_full,
            "Database changes must invalidate cached misses");
}

void test_probe_coverage() {
    const std::array expensive{Match{1, "a"}, Match{2, "b"}};
    const std::array cheap{Match{1, "a"}, Match{2, "b"}, Match{2, "b"}};
    const std::array first{Match{3, "c"}};
    const std::array competing{Match{3, "other_c"}};
    const std::array inputs{ProbeCoverageInput{expensive, 10}, ProbeCoverageInput{first, 10},
                            ProbeCoverageInput{competing, 4}, ProbeCoverageInput{cheap, 1},
                            ProbeCoverageInput{first, 1}};

    const auto plan = cover_probe_matches(inputs);
    require(plan.claims == 4 && plan.indices == std::vector<std::size_t>{1, 2, 3},
            "Coverage must keep the first claimant at conflicts and choose cheaper uncontested alternatives");
}

void test_rust_identity(const fs::path &root) {
    const std::string commit = "25ef9e3d85d934b27d9dada2f9dd52b1dc63bb04";
    const auto binary = root / "rust-input";
    const auto tags = root / "tags.json";

    write_file(binary, std::string(256 * 1024 + 93, 'x') + "/rustc/" + commit + "/library/core");
    write_file(tags, "{\"" + commit + "\": \"1.77.2\"}");
    const auto identity = identify_rust(binary, tags);

    require(identity.commit == commit && identity.version == "1.77.2", "Rust identity across chunk boundary");
}

void test_rust_releases(const fs::path &root) {
    const auto tags = root / "release-tags.json";
    write_file(tags, R"({
        "0000000000000000000000000000000000000001": "1.99.2",
        "0000000000000000000000000000000000000002": "1.100.0",
        "0000000000000000000000000000000000000003": "1.99.10",
        "0000000000000000000000000000000000000004": "1.99.2",
        "0000000000000000000000000000000000000005": "1.101.0-beta.1",
        "0000000000000000000000000000000000000006": "1.102.0+custom",
        "invalid-key": "1.103.0",
        "0000000000000000000000000000000000000007": "1.21.0",
        "0000000000000000000000000000000000000008": "1.22.0"
    })");

    const std::vector<std::string> expected{"1.100.0", "1.99.10", "1.99.2", "1.22.0"};
    require(rust_releases(tags) == expected, "Rust release choices must be compatible, unique, and newest first");
    require(rust_releases(root / "missing-tags.json").empty(), "Missing release tags must allow manual entry");
}

void test_rust_distribution(const fs::path &root) {
    const auto index = root / "manifests.txt";
    write_file(index,
               "static.rust-lang.org/dist/2024-02-29/channel-rust-nightly.toml\r\n"
               "static.rust-lang.org/dist/2025-02-29/channel-rust-nightly.toml\n"
               "static.rust-lang.org/dist/2024-03-01/channel-rust-nightly.toml\n"
               "static.rust-lang.org/dist/2024-03-01/channel-rust-nightly.toml\n"
               "static.rust-lang.org/dist/2024-03-01/channel-rust-beta.toml\n"
               "static.rust-lang.org/dist/2024-03-01/channel-rust-1.99.12.toml\n"
               "static.rust-lang.org/dist/2024-03-01/channel-rust-1.100.0.toml\n"
               "static.rust-lang.org/dist/2017-10-12/channel-rust-1.21.0.toml\n"
               "static.rust-lang.org/dist/2017-09-07/channel-rust-nightly.toml\n"
               "static.rust-lang.org/dist/2017-10-07/channel-rust-beta.toml\n"
               "example.org/dist/2024-03-02/channel-rust-nightly.toml\n");

    const std::vector<std::string> expected{"1.100.0", "1.99.12", "nightly-2024-03-01",
                                            "nightly-2024-02-29", "beta-2024-03-01"};
    require(parse_rust_manifest_index(index) == expected, "Incorrect Rust distribution index choices");
    require(rust_manifest_url("1.100.0") == "https://static.rust-lang.org/dist/channel-rust-1.100.0.toml",
            "Incorrect stable Rust manifest URL");
    require(rust_manifest_url("nightly") == "https://static.rust-lang.org/dist/channel-rust-nightly.toml",
            "Incorrect current nightly Rust manifest URL");
    require(rust_manifest_url("nightly-2024-02-29") ==
                "https://static.rust-lang.org/dist/2024-02-29/channel-rust-nightly.toml",
            "Incorrect archived nightly Rust manifest URL");
    require(rust_manifest_url("beta-2024-03-01") == "https://static.rust-lang.org/dist/2024-03-01/channel-rust-beta.toml",
            "Incorrect archived beta Rust manifest URL");

    for (const auto *invalid : {"nightly-2025-02-29", "nightly-../2024-03-01", "nightly-2024-3-01", "1.2"}) {
        bool rejected = false;
        try {
            rust_manifest_url(invalid);
        } catch (const std::runtime_error &) {
            rejected = true;
        }
        require(rejected, "Invalid Rust version must not produce a manifest URL");
    }
}

void test_rust_distribution_targets(const fs::path &root) {
    const auto manifest = root / "channel-rust.toml";
    const std::string commit(40, 'a');
    const std::string hash(64, 'b');
    const std::string base = "https://static.rust-lang.org/dist/";

    std::string contents = "[pkg.rustc]\ngit_commit_hash = \"" + commit + "\"\n";
    contents += "[pkg.rust-std.target.x86_64-unknown-linux-musl]\navailable = true\n";
    contents += "url = \"" + base + "musl.tar.gz\"\nhash = \"" + hash + "\"\n";
    contents += "xz_url = \"" + base + "musl.tar.xz\"\nxz_hash = \"" + hash + "\"\n";
    contents += "[pkg.rust-std.target.\"thumbv8m.main-none-eabi\"]\navailable = true\n";
    contents += "url = \"" + base + "thumb.tar.gz\"\nhash = \"" + hash + "\"\n";
    contents += "[pkg.rust-std.target.aarch64-apple-ios]\navailable = false\n";
    contents += "url = \"" + base + "ios.tar.gz\"\nhash = \"" + hash + "\"\n";
    contents += "[pkg.rust-std.target.wasm32-wasip1]\navailable = true\n";
    contents += "url = \"" + base + "wasm.tar.gz\"\nhash = \"" + hash + "\"\n";
    contents += "[pkg.rust-std.target.aarch64-linux-android]\navailable = true\n";
    contents += "url = \"https://example.org/foreign.tar.gz\"\nhash = \"" + hash + "\"\n";
    write_file(manifest, contents);

    const auto distribution = parse_rust_distribution(manifest, "1.100.0");
    require(distribution.version == "1.100.0" && distribution.commit == commit,
            "Rust manifest must retain toolchain identity");
    require(distribution.archives.size() == 2, "Only published archives with a supported parser belong in the list");
    require(distribution.archives[0].target == "thumbv8m.main-none-eabi" &&
                distribution.archives[0].url == base + "thumb.tar.gz",
            "Rust manifest must read quoted targets and gzip archives");
    require(distribution.archives[1].target == "x86_64-unknown-linux-musl" &&
                distribution.archives[1].url == base + "musl.tar.xz" && distribution.archives[1].sha256 == hash,
            "Rust manifest must prefer the published xz archive and its digest");
}

void test_process(const fs::path &root, const fs::path &program) {
#ifndef _WIN32
    const auto worker = root / "extracted-worker";
    write_file(worker, "");
    fs::permissions(worker, fs::perms::owner_read | fs::perms::owner_write);
    prepare_bundled_executable(worker);
    require(fs::status(worker).permissions() == fs::perms::owner_all,
            "Worker execute permission repair failed");
#endif

    const std::array<std::string, 4> arguments{path_text(program), "echo", "hé llo \"world\"", "trailing\\"};
    const auto log = root / "quoted output.log";
    require(run_process(arguments, log) == 0, "Child process could not preserve its arguments");

    write_file(root / "digest", "abc");
    require(archive_sha256(root / "digest", log, {}) ==
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "SHA-256 verification failed");

    std::stop_source stop;
    std::jthread interrupter([&] {
        std::this_thread::sleep_for(75ms);
        stop.request_stop();
    });

    const std::array<std::string, 2> args{path_text(program), "sleep"};
    try {
        run_process(args, root / "sleep.log", stop.get_token(), 2s);
    } catch (const std::runtime_error &error) {
        require(std::string_view(error.what()) == "Cancelled", "Cancellation failed");
        return;
    }

    throw std::runtime_error("Cancelled process unexpectedly completed");
}

int mock_worker(const fs::path &job_list, const fs::path &result_dir) {
    write_file(result_dir / "ready", {});
    std::ifstream input(job_list);
    std::string path;
    unsigned index = 0;

    while (input >> std::quoted(path)) {
        if (text_path(path).filename() == "failure.sig") {
            return 7;
        }

        const auto pending = result_dir / "pending";
        {
            std::ofstream output(pending);
            write_result(output, {1, {{0x100, path}}, {}}, ProbeResultFormat::matches_and_candidates);
        }
        fs::rename(pending, result_dir / std::to_string(index++));
    }

    return 0;
}

void test_worker_recovery(const fs::path &root, const fs::path &program) {
    const auto snapshot = root / "dummy.i64";
    write_file(snapshot, "dummy snapshot");
    const std::array<fs::path, 3> jobs{"first.sig", "failure.sig", "last.sig"};
    ProbeBatch batch;
    probe_batch(fs::canonical(program), snapshot, jobs, 1, batch, {});

    require(batch.completed == jobs.size(), "Not all jobs accounted for");
    require(batch.results[0].modules == 1 && batch.results[0].matches.front().name == "first.sig",
            "Initial result was lost during worker failure");
    require(!batch.results[1].modules && batch.results[1].error.find("status 7") != std::string::npos,
            "Worker process failure was not attributed to the interrupted item");
    require(batch.results[2].modules == 1 && batch.results[2].matches.front().name == "last.sig",
            "Worker restart failed to complete remaining jobs");
}
} // namespace

static int test_main(std::span<const std::string> arguments) {
    try {
        if (arguments.size() == 5 && arguments[1] == "probe-worker") {
            return mock_worker(text_path(arguments[3]), text_path(arguments[4]));
        }
        if (arguments.size() == 4 && arguments[1] == "echo") {
            return arguments[2] == "hé llo \"world\"" && arguments[3] == "trailing\\" ? 0 : 1;
        }
        if (arguments.size() == 2 && arguments[1] == "sleep") {
            std::this_thread::sleep_for(5s);
            return 0;
        }

        TempDirectory tmp;
        const auto program = fs::canonical(text_path(arguments.front()));
        test_catalog(tmp.path());
        test_result_protocol();
        test_application_batch(tmp.path());
        test_probe_coverage();
        test_rust_identity(tmp.path());
        test_rust_releases(tmp.path());
        test_rust_distribution(tmp.path());
        test_rust_distribution_targets(tmp.path());
        test_process(tmp.path(), program);
        test_worker_recovery(tmp.path(), program);
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }

    return 0;
}

#ifdef _WIN32
int wmain(int argc, wchar_t **argv) {
    std::vector<std::string> arguments;
    arguments.reserve(argc);
    for (int index = 0; index < argc; ++index) {
        arguments.push_back(path_text(fs::path(argv[index])));
    }
    return test_main(arguments);
}
#else
int main(int argc, char **argv) {
    return test_main(std::vector<std::string>(argv, argv + argc));
}
#endif
