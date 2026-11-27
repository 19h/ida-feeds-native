#include "rust.hpp"
#include "platform.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <regex>
#include <set>
#include <stdexcept>
#include <string_view>

namespace feeds {
namespace {
using namespace std::string_view_literals;

constexpr std::string_view rust_dist = "https://static.rust-lang.org/dist/";
constexpr std::string_view rust_manifest_index = "https://static.rust-lang.org/manifests.txt";
// These are the first manifests in each channel with the full rustc commit.
constexpr std::array earliest_stable_manifest{1u, 22u, 0u};
constexpr std::string_view earliest_nightly_manifest = "2017-09-08";
constexpr std::string_view earliest_beta_manifest = "2017-10-12";

std::string_view trim(std::string_view text) {
    const auto first = text.find_first_not_of(" \t\r\n");
    if (first == text.npos) {
        return {};
    }
    return text.substr(first, text.find_last_not_of(" \t\r\n") - first + 1);
}

bool is_hex(std::string_view text, std::size_t count) {
    return text.size() == count && text.find_first_not_of("0123456789abcdefABCDEF") == text.npos;
}

std::optional<unsigned> decimal(std::string_view text) {
    unsigned value = 0;
    if (text.empty() || text.size() > 4) {
        return std::nullopt;
    }
    const auto end = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, value);
    if (result.ec != std::errc{} || result.ptr != end) {
        return std::nullopt;
    }
    return value;
}

std::optional<std::array<unsigned, 3>> release_number(std::string_view text) {
    std::array<unsigned, 3> numbers{};
    for (std::size_t index = 0; index < numbers.size(); ++index) {
        const auto separator = text.find('.');
        if ((separator == text.npos) != (index == numbers.size() - 1)) {
            return std::nullopt;
        }
        const auto number = decimal(text.substr(0, separator));
        if (!number) {
            return std::nullopt;
        }
        numbers[index] = *number;
        if (separator != text.npos) {
            text.remove_prefix(separator + 1);
        }
    }
    return numbers;
}

bool valid_archive_date(std::string_view date) {
    if (date.size() != 10 || date[4] != '-' || date[7] != '-') {
        return false;
    }
    const auto year = decimal(date.substr(0, 4));
    const auto month = decimal(date.substr(5, 2));
    const auto day = decimal(date.substr(8, 2));
    return year && *year != 0 && month && day &&
           (std::chrono::year(static_cast<int>(*year)) / *month / *day).ok();
}

std::string_view pat_tool(std::string_view target) {
    const auto separator = target.find('-');
    if (separator == target.npos || target.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_-."sv) != target.npos) {
        return {};
    }
    const auto arch = target.substr(0, separator);
    const bool x86 = arch == "x86_64" || arch == "i586" || arch == "i686";
    const bool arm64 = arch == "aarch64" || arch == "aarch64_be" || arch == "arm64ec";

    if (target.find("-apple-") != target.npos) {
        return x86 || arm64 || arch.starts_with("arm") ? "pmacho"sv : ""sv;
    }
    if (target.find("-windows-") != target.npos || target.ends_with("-uefi")) {
        return x86 || arm64 || arch.starts_with("thumb") ? "pcf"sv : ""sv;
    }

    constexpr std::array elf_prefixes{"arm"sv, "thumb"sv, "mips"sv, "powerpc"sv, "riscv"sv, "sparc"sv};
    if (x86 || arm64 || arch == "s390x" || std::ranges::any_of(elf_prefixes, [arch](auto prefix) {
            return arch.starts_with(prefix);
        })) {
        return "pelf"sv;
    }
    return {};
}

void checked(const std::vector<std::string> &args, const fs::path &log, std::stop_token stop) {
    const int result = run_process(args, log, stop);
    if (result != 0) {
        throw std::runtime_error(args.front() + " exited with " + std::to_string(result) + ": " + tail(log));
    }
}

void download(const std::string &url, const fs::path &output, const fs::path &log, std::stop_token stop,
              std::string limit) {
    if (!url.starts_with(rust_dist) || url.find_first_of("\r\n\\") != url.npos) {
        throw std::runtime_error("Invalid Rust distribution URL");
    }
    checked({path_text(system_tool("curl")), "-q", "--fail", "--silent", "--show-error", "--proto", "=https",
             "--connect-timeout", "15", "--max-time", "600", "--retry", "2", "--max-filesize",
             std::move(limit), "--output", path_text(output), "--", url},
            log, stop);
}

struct ArchiveEntry {
    std::string url;
    std::string hash;
    std::string xz_url;
    std::string xz_hash;
    bool available = false;
};

} // namespace

RustDistribution parse_rust_distribution(const fs::path &path, std::string version) {
    // Read the scalar fields from the two rustup v2 tables used by this workflow.
    std::ifstream input(path);
    if (!input) {
        throw std::runtime_error("Cannot open Rust channel manifest");
    }
    constexpr auto prefix = "[pkg.rust-std.target."sv;
    RustDistribution distribution{std::move(version), {}, {}};
    std::map<std::string, ArchiveEntry, std::less<>> entries;
    ArchiveEntry *entry = nullptr;
    bool compiler = false;
    std::string line;
    while (std::getline(input, line)) {
        const auto text = trim(line);
        if (text.starts_with('[')) {
            compiler = text == "[pkg.rustc]";
            entry = nullptr;
            if (text.starts_with(prefix) && text.ends_with(']')) {
                auto target = text.substr(prefix.size(), text.size() - prefix.size() - 1);
                if (target.size() >= 2 && target.front() == '"' && target.back() == '"') {
                    target = target.substr(1, target.size() - 2);
                }
                if (!pat_tool(target).empty()) {
                    entry = &entries[std::string(target)];
                }
            }
            continue;
        }
        const auto equals = text.find('=');
        if (equals == text.npos || (!compiler && entry == nullptr)) {
            continue;
        }
        const auto key = trim(text.substr(0, equals));
        auto value = trim(text.substr(equals + 1));
        if (entry != nullptr && key == "available") {
            entry->available = value == "true";
            continue;
        }
        if (value.size() < 2 || value.front() != '"' || value.back() != '"') {
            continue;
        }
        value = value.substr(1, value.size() - 2);
        if (compiler && key == "git_commit_hash") {
            distribution.commit = lowercase(std::string(value));
        }
        if (entry != nullptr) {
            if (key == "url") {
                entry->url = value;
            } else if (key == "hash") {
                entry->hash = value;
            } else if (key == "xz_url") {
                entry->xz_url = value;
            } else if (key == "xz_hash") {
                entry->xz_hash = value;
            }
        }
    }
    if (!is_hex(distribution.commit, 40)) {
        throw std::runtime_error("Rust distribution manifest has no full compiler commit");
    }

    for (auto &[target, archive] : entries) {
        if (!archive.available) {
            continue;
        }
        if (archive.xz_url.starts_with(rust_dist) && is_hex(archive.xz_hash, 64)) {
            distribution.archives.push_back({target, std::move(archive.xz_url), std::move(archive.xz_hash)});
        } else if (archive.url.starts_with(rust_dist) && is_hex(archive.hash, 64)) {
            distribution.archives.push_back({target, std::move(archive.url), std::move(archive.hash)});
        }
    }
    return distribution;
}

namespace {
std::string release_for_commit(const fs::path &tags, const std::string &commit) {
    if (commit.empty()) {
        return {};
    }
    std::ifstream input(tags);
    std::string line;
    while (std::getline(input, line)) {
        const auto key = line.find('"' + commit + '"');
        if (key == line.npos) {
            continue;
        }
        const auto colon = line.find(':', key + commit.size() + 2);
        if (colon == line.npos) {
            continue;
        }
        const auto start = line.find('"', colon + 1);
        const auto end = start == line.npos ? line.npos : line.find('"', start + 1);
        if (end != line.npos) {
            auto version = line.substr(start + 1, end - start - 1);
            if (release_number(version)) {
                return version;
            }
        }
    }
    return {};
}

bool omit_collisions(const fs::path &path, std::string &previous) {
    std::ifstream input(path);
    if (!input) {
        throw std::runtime_error("sigmake failed without a collision file");
    }

    std::string exclusions;
    std::string line;
    while (std::getline(input, line)) {
        if (!line.starts_with(';')) {
            exclusions += line;
            exclusions += '\n';
        }
    }
    if (!input.eof()) {
        throw std::runtime_error("Cannot read sigmake collision file");
    }
    if (exclusions == previous) {
        return false;
    }
    input.close();

    const auto replacement = path.parent_path() / "filtered.exc";
    std::ofstream output(replacement);
    output << exclusions;
    output.close();
    if (!output) {
        throw std::runtime_error("Cannot rewrite sigmake collision file");
    }
    fs::rename(replacement, path);
    previous = std::move(exclusions);
    return true;
}
} // namespace

std::vector<std::string> rust_releases(const fs::path &tags) {
    std::ifstream input(tags);
    if (!input) {
        return {};
    }

    const std::string contents{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    static const std::regex entry(R"tag("[0-9a-fA-F]{40}"\s*:\s*"([0-9.]+)")tag");
    std::map<std::array<unsigned, 3>, std::string, std::greater<>> releases;

    for (auto match = std::sregex_iterator(contents.begin(), contents.end(), entry);
         match != std::sregex_iterator(); ++match) {
        auto version = (*match)[1].str();
        const auto numbers = release_number(version);
        if (numbers && *numbers >= earliest_stable_manifest) {
            releases.try_emplace(*numbers, std::move(version));
        }
    }

    std::vector<std::string> result;
    result.reserve(releases.size());
    for (auto &[numbers, version] : releases) {
        result.push_back(std::move(version));
    }
    return result;
}

std::vector<std::string> parse_rust_manifest_index(const fs::path &index) {
    constexpr auto prefix = "static.rust-lang.org/dist/"sv;
    constexpr auto filename = "channel-rust-"sv;
    constexpr auto suffix = ".toml"sv;
    std::map<std::array<unsigned, 3>, std::string, std::greater<>> stable;
    std::set<std::string, std::greater<>> nightly;
    std::set<std::string, std::greater<>> beta;

    std::ifstream input(index);
    std::string line;
    while (std::getline(input, line)) {
        auto path = trim(line);
        if (!path.starts_with(prefix) || !path.ends_with(suffix)) {
            continue;
        }
        path.remove_prefix(prefix.size());
        path.remove_suffix(suffix.size());
        const auto date = path.substr(0, 10);
        if (!valid_archive_date(date) || path.size() <= date.size() || path[date.size()] != '/') {
            continue;
        }
        path.remove_prefix(date.size() + 1);
        if (!path.starts_with(filename)) {
            continue;
        }
        const auto version = path.substr(filename.size());

        if (version == "nightly" && date >= earliest_nightly_manifest) {
            nightly.emplace("nightly-" + std::string(date));
        } else if (version == "beta" && date >= earliest_beta_manifest) {
            beta.emplace("beta-" + std::string(date));
        } else if (const auto numbers = release_number(version); numbers && *numbers >= earliest_stable_manifest) {
            stable.try_emplace(*numbers, version);
        }
    }

    std::vector<std::string> choices;
    choices.reserve(stable.size() + nightly.size() + beta.size());
    for (auto &[numbers, version] : stable) {
        choices.push_back(std::move(version));
    }
    choices.insert(choices.end(), nightly.begin(), nightly.end());
    choices.insert(choices.end(), beta.begin(), beta.end());
    return choices;
}

std::vector<std::string> fetch_rust_manifest_index(std::stop_token stop) {
    try {
        const TempDirectory staging;
        const auto index = staging.path() / "manifests.txt";
        const auto log = staging.path() / "curl.log";
        const std::vector<std::string> args{
            path_text(system_tool("curl")), "-q", "--fail", "--silent", "--proto", "=https",
            "--connect-timeout", "3", "--max-time", "6", "--max-filesize", "2000000",
            "--output", path_text(index), "--", std::string(rust_manifest_index),
        };
        if (run_process(args, log, stop, std::chrono::seconds(8)) == 0) {
            return parse_rust_manifest_index(index);
        }
    } catch (const std::runtime_error &) {
        // The bundled tag catalog remains available when refreshing fails.
    }
    return {};
}

std::string rust_manifest_url(std::string_view version) {
    if (release_number(version) || version == "nightly" || version == "beta") {
        return std::string(rust_dist) + "channel-rust-" + std::string(version) + ".toml";
    }
    const auto separator = version.find('-');
    if (separator != version.npos) {
        const auto channel = version.substr(0, separator);
        const auto date = version.substr(separator + 1);
        if ((channel == "nightly" || channel == "beta") && valid_archive_date(date)) {
            return std::string(rust_dist) + std::string(date) + "/channel-rust-" + std::string(channel) + ".toml";
        }
    }
    throw std::runtime_error("Enter a Rust release, nightly, beta, or a channel with a date (YYYY-MM-DD)");
}

RustIdentity identify_rust(const fs::path &binary, const fs::path &tags, std::stop_token stop) {
    std::ifstream input(binary, std::ios::binary);
    RustIdentity result;
    if (!input) {
        return result;
    }
    std::string chunk(256 * 1024 + 96, '\0');
    std::size_t overlap = 0;
    while (!stop.stop_requested()) {
        input.read(chunk.data() + overlap, chunk.size() - overlap);
        const auto bytes = std::size_t(input.gcount());
        if (bytes == 0) {
            break;
        }
        const std::string_view data(chunk.data(), bytes + overlap);
        if (result.commit.empty()) {
            for (auto position = data.find("/rustc/"); position != data.npos;
                 position = data.find("/rustc/", position + 7)) {
                const auto hash = data.substr(position + 7, 40);
                if (is_hex(hash, 40)) {
                    result.commit = lowercase(std::string(hash));
                    break;
                }
            }
        }
        if (result.version.empty()) {
            constexpr auto marker = "rustc version "sv;
            for (auto position = data.find(marker); position != data.npos;
                 position = data.find(marker, position + marker.size())) {
                const auto start = position + marker.size();
                const auto end = data.find_first_not_of("0123456789.", start);
                if (end != data.npos && data[end] != '-' && data[end] != '+') {
                    auto version = std::string(data.substr(start, end - start));
                    if (release_number(version)) {
                        result.version = std::move(version);
                        break;
                    }
                }
            }
        }
        if (!result.commit.empty() && !result.version.empty()) {
            break;
        }
        overlap = std::min<std::size_t>(96, data.size());
        std::memmove(chunk.data(), data.data() + data.size() - overlap, overlap);
    }
    if (const auto release = release_for_commit(tags, result.commit); !release.empty()) {
        result.version = release;
    }
    return result;
}

RustDistribution fetch_rust_distribution(std::string version, std::stop_token stop) {
    const auto url = rust_manifest_url(version);
    const TempDirectory staging;
    const auto manifest = staging.path() / "manifest.toml";
    download(url, manifest, staging.path() / "curl.log", stop, "5000000");
    return parse_rust_distribution(manifest, std::move(version));
}

fs::path generate_rust_signature(const RustRequest &request, std::stop_token stop) {
    return generate_rust_signature(request, fetch_rust_distribution(request.version, stop), stop);
}

fs::path generate_rust_signature(const RustRequest &request, const RustDistribution &distribution,
                                 std::stop_token stop) {
    if (!is_hex(distribution.commit, 40)) {
        throw std::runtime_error("Rust distribution manifest has no full compiler commit");
    }
    if (!request.commit.empty() && !is_hex(request.commit, 40)) {
        throw std::runtime_error("Invalid rustc commit");
    }
    if (distribution.version != request.version) {
        throw std::runtime_error("Rust distribution version does not match the requested toolchain");
    }
    if (!request.commit.empty() && lowercase(request.commit) != distribution.commit) {
        throw std::runtime_error("The Rust toolchain does not match the detected compiler commit");
    }

    const auto archive_info = std::ranges::find(distribution.archives, request.target, &RustArchive::target);
    const auto parser = pat_tool(request.target);
    if (archive_info == distribution.archives.end() || parser.empty()) {
        throw std::runtime_error("No supported rust-std archive for " + request.version + " and " + request.target);
    }

    const auto pat = fs::absolute(executable_path(request.flair / parser));
    const auto sigmake = fs::absolute(executable_path(request.flair / "sigmake"));
    const auto zipsig = fs::absolute(executable_path(request.flair / "zipsig"));
    for (const auto &tool : {pat, sigmake, zipsig}) {
        if (!fs::is_regular_file(tool)) {
            throw std::runtime_error("Missing FLAIR tool: " + path_text(tool));
        }
    }

    fs::create_directories(request.output);
    TempDirectory staging(fs::absolute(request.output));
    const auto root = staging.path();
    const auto log = root / "tool.log";
    const auto archive = root / "rust-std.tar";

    const auto stem = "rust-autosig-" + distribution.commit + "-" + request.target;
    const auto destination = fs::absolute(request.output) / (stem + ".sig");
    if (read_signature(destination)) {
        return destination;
    }

    download(archive_info->url, archive, log, stop, "536870912");
    if (lowercase(archive_sha256(archive, log, stop)) != lowercase(archive_info->sha256)) {
        throw std::runtime_error("Rust archive SHA-256 does not match the manifest");
    }

    const auto extracted = root / "objects";
    fs::create_directory(extracted);
    checked({path_text(system_tool("tar")), "-xf", path_text(archive), "-C", path_text(extracted),
             "--no-same-owner", "--no-same-permissions"},
            log, stop);
    std::vector<std::string> objects;
    for (const auto &entry : fs::recursive_directory_iterator(extracted)) {
        const auto extension = entry.path().extension();
        if (fs::is_regular_file(entry.symlink_status()) &&
            (extension == ".rlib" || extension == ".o" || extension == ".a")) {
            objects.push_back(path_text(entry.path()));
        }
    }
    if (objects.empty()) {
        throw std::runtime_error("Rust standard library archive contains no object files");
    }
    std::ranges::sort(objects);
    const auto pattern = root / (stem + ".pat");
    std::vector<std::string> args{path_text(pat), "-S"};
    args.insert(args.end(), objects.begin(), objects.end());
    args.push_back(path_text(pattern));
    checked(args, log, stop);

    const auto signature = root / (stem + ".sig");
    args = {path_text(sigmake), "-nRust " + request.version + " " + request.target, path_text(pattern),
            path_text(signature)};
    const auto collisions = root / (stem + ".exc");
    constexpr unsigned max_collision_passes = 16;
    std::string previous_exclusions;

    // Sigmake can append more collisions after processing the existing exclusions.
    for (unsigned pass = 0; run_process(args, log, stop) != 0; ++pass) {
        if (stop.stop_requested()) {
            throw std::runtime_error("Cancelled");
        }
        if (pass == max_collision_passes || !fs::exists(collisions) ||
            !omit_collisions(collisions, previous_exclusions)) {
            throw std::runtime_error("sigmake failed: " + tail(log));
        }
    }

    checked({path_text(zipsig), path_text(signature)}, log, stop);
    if (!read_signature(signature)) {
        throw std::runtime_error("FLAIR did not produce a readable signature");
    }
    if (stop.stop_requested()) {
        throw std::runtime_error("Cancelled");
    }
    fs::rename(signature, destination);
    return destination;
}
} // namespace feeds
