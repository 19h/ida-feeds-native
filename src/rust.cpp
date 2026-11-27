#include "rust.hpp"
#include "platform.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <regex>
#include <stdexcept>
#include <string_view>

namespace feeds {
namespace {
using namespace std::string_view_literals;

constexpr std::string_view rust_dist = "https://static.rust-lang.org/dist/";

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

bool is_release(const std::string &text) {
    static const std::regex pattern(R"([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})");
    return std::regex_match(text, pattern);
}

std::string pat_tool(std::string_view target) {
    constexpr std::array supported{
        std::pair{"x86_64-pc-windows-gnu"sv, "pcf"sv},   std::pair{"x86_64-pc-windows-msvc"sv, "pcf"sv},
        std::pair{"i686-pc-windows-gnu"sv, "pcf"sv},     std::pair{"i686-pc-windows-msvc"sv, "pcf"sv},
        std::pair{"aarch64-pc-windows-msvc"sv, "pcf"sv}, std::pair{"x86_64-unknown-linux-gnu"sv, "pelf"sv},
        std::pair{"i686-unknown-linux-gnu"sv, "pelf"sv}, std::pair{"aarch64-unknown-linux-gnu"sv, "pelf"sv},
        std::pair{"x86_64-unknown-none"sv, "pelf"sv},    std::pair{"aarch64-apple-darwin"sv, "pmacho"sv},
        std::pair{"x86_64-apple-darwin"sv, "pmacho"sv},
    };
    for (const auto &[triple, tool] : supported) {
        if (triple == target) {
            return std::string(tool);
        }
    }
    throw std::runtime_error("Unsupported Rust target: " + std::string(target));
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

struct Manifest {
    std::string commit, url, hash, xz_url, xz_hash;
};

Manifest parse_manifest(const fs::path &path, const std::string &target) {
    // Read the scalar fields from the two rustup v2 tables used by this workflow.
    std::ifstream input(path);
    if (!input) {
        throw std::runtime_error("Cannot open Rust channel manifest");
    }
    const auto table = "[pkg.rust-std.target." + target + "]";
    const auto quoted = "[pkg.rust-std.target.\"" + target + "\"]";
    enum class Section { other, compiler, stdlib };
    auto section = Section::other;
    Manifest manifest;
    std::string line;
    while (std::getline(input, line)) {
        const auto text = trim(line);
        if (text.starts_with('[')) {
            section = text == "[pkg.rustc]"             ? Section::compiler
                      : text == table || text == quoted ? Section::stdlib
                                                        : Section::other;
            continue;
        }
        const auto equals = text.find('=');
        if (equals == text.npos || section == Section::other) {
            continue;
        }
        const auto key = trim(text.substr(0, equals));
        auto value = trim(text.substr(equals + 1));
        if (value.size() < 2 || value.front() != '"' || value.back() != '"') {
            continue;
        }
        value = value.substr(1, value.size() - 2);
        if (section == Section::compiler && key == "git_commit_hash") {
            manifest.commit = lowercase(std::string(value));
        }
        if (section == Section::stdlib) {
            if (key == "url") {
                manifest.url = value;
            }
            if (key == "hash") {
                manifest.hash = value;
            }
            if (key == "xz_url") {
                manifest.xz_url = value;
            }
            if (key == "xz_hash") {
                manifest.xz_hash = value;
            }
        }
    }
    if (!manifest.xz_url.empty()) {
        manifest.url = std::move(manifest.xz_url);
        manifest.hash = std::move(manifest.xz_hash);
    }
    if (!is_hex(manifest.commit, 40) || !is_hex(manifest.hash, 64) || manifest.url.empty()) {
        throw std::runtime_error("Manifest has no complete rust-std entry for " + target);
    }
    return manifest;
}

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
            if (is_release(version)) {
                return version;
            }
        }
    }
    return {};
}

void omit_collisions(const fs::path &path) {
    std::ifstream input(path);
    if (!input) {
        throw std::runtime_error("sigmake failed without a collision file");
    }
    const auto replacement = path.parent_path() / "filtered.exc";
    std::ofstream output(replacement);
    std::string line;
    while (std::getline(input, line)) {
        if (!line.starts_with(';')) {
            output << line << '\n';
        }
    }
    output.close();
    if (!input.eof() || !output) {
        throw std::runtime_error("Cannot rewrite sigmake collision file");
    }
    input.close();
    fs::rename(replacement, path);
}
} // namespace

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
                    if (is_release(version)) {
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

fs::path generate_rust_signature(const RustRequest &request, std::stop_token stop) {
    if (!is_release(request.version)) {
        throw std::runtime_error("Rust version must be a stable release (major.minor.patch)");
    }
    if (!request.commit.empty() && !is_hex(request.commit, 40)) {
        throw std::runtime_error("Invalid rustc commit");
    }
    const auto pat = fs::absolute(executable_path(request.flair / pat_tool(request.target)));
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
    const auto manifest_path = root / "manifest.toml";
    const auto archive = root / "rust-std.tar";
    download(std::string(rust_dist) + "channel-rust-" + request.version + ".toml", manifest_path, log, stop,
             "5000000");
    const auto manifest = parse_manifest(manifest_path, request.target);
    if (!request.commit.empty() && lowercase(request.commit) != manifest.commit) {
        throw std::runtime_error("The Rust release does not match the detected compiler commit");
    }

    const auto stem = "rust-autosig-" + manifest.commit + "-" + request.target;
    const auto destination = fs::absolute(request.output) / (stem + ".sig");
    if (read_signature(destination)) {
        return destination;
    }

    download(manifest.url, archive, log, stop, "536870912");
    if (lowercase(archive_sha256(archive, log, stop)) != lowercase(manifest.hash)) {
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
    if (run_process(args, log, stop) != 0) {
        const auto collisions = root / (stem + ".exc");
        if (!fs::exists(collisions)) {
            throw std::runtime_error("sigmake failed: " + tail(log));
        }
        omit_collisions(collisions);
        checked(args, log, stop);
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
