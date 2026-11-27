#include "process.hpp"

#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <spawn.h>
#include <stdexcept>
#include <system_error>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

namespace feeds {
namespace {
void check(int code, const char *operation) {
    if (code != 0) {
        throw std::system_error(code, std::generic_category(), operation);
    }
}

struct SpawnActions {
    posix_spawn_file_actions_t value;
    SpawnActions() {
        check(posix_spawn_file_actions_init(&value), "spawn file actions");
    }
    ~SpawnActions() {
        posix_spawn_file_actions_destroy(&value);
    }
};

struct SpawnAttributes {
    posix_spawnattr_t value;
    SpawnAttributes() {
        check(posix_spawnattr_init(&value), "spawn attributes");
    }
    ~SpawnAttributes() {
        posix_spawnattr_destroy(&value);
    }
};
} // namespace

TempDirectory::TempDirectory(const fs::path &parent) {
    auto name = (parent / "ida-feeds.XXXXXXXX").string();
    if (mkdtemp(name.data()) == nullptr) {
        check(errno, "mkdtemp");
    }
    path_ = std::move(name);
}

int run_process(std::span<const std::string> arguments, const fs::path &log, std::stop_token stop,
                std::chrono::seconds timeout, const std::function<bool()> &poll, const fs::path &runtime) {
    if (arguments.empty()) {
        throw std::invalid_argument("Process requires an executable");
    }
    if (stop.stop_requested()) {
        throw std::runtime_error("Cancelled");
    }
    std::vector<char *> argv;
    for (const auto &argument : arguments) {
        argv.push_back(const_cast<char *>(argument.c_str()));
    }
    argv.push_back(nullptr);

    SpawnActions actions;
    SpawnAttributes attributes;
    check(posix_spawn_file_actions_addopen(&actions.value, STDIN_FILENO, "/dev/null", O_RDONLY, 0),
          "redirect stdin");
    check(posix_spawn_file_actions_addopen(&actions.value, STDOUT_FILENO, log.c_str(),
                                           O_WRONLY | O_CREAT | O_TRUNC, 0600),
          "redirect stdout");
    check(posix_spawn_file_actions_adddup2(&actions.value, STDOUT_FILENO, STDERR_FILENO), "redirect stderr");
    check(posix_spawnattr_setpgroup(&attributes.value, 0), "set process group");
    short flags = POSIX_SPAWN_SETPGROUP;
#ifdef __APPLE__
    flags |= POSIX_SPAWN_CLOEXEC_DEFAULT;
#endif
    check(posix_spawnattr_setflags(&attributes.value, flags), "set spawn flags");
#ifdef FEEDS_HAVE_SPAWN_CLOSEFROM
    check(posix_spawn_file_actions_addclosefrom_np(&actions.value, STDERR_FILENO + 1),
          "close child descriptors");
#endif

    std::vector<char *> environment;
    std::string library_path;
    if (!runtime.empty()) {
#ifdef __APPLE__
        constexpr std::string_view key = "DYLD_LIBRARY_PATH=";
#else
        constexpr std::string_view key = "LD_LIBRARY_PATH=";
#endif
        library_path = std::string(key) + runtime.string();
        for (auto entry = environ; *entry != nullptr; ++entry) {
            const std::string_view value(*entry);
            if (value.starts_with(key)) {
                if (value.size() > key.size()) {
                    library_path += ':' + std::string(value.substr(key.size()));
                }
            } else {
                environment.push_back(*entry);
            }
        }
        environment.push_back(library_path.data());
        environment.push_back(nullptr);
    }

    pid_t pid;
    check(posix_spawn(&pid, argv.front(), &actions.value, &attributes.value, argv.data(),
                      environment.empty() ? environ : environment.data()),
          argv.front());

    int status = 0;
    try {
        return monitor_process(arguments.front(), stop, timeout, poll, [&]() -> std::optional<int> {
            const auto waited = waitpid(pid, &status, WNOHANG);
            if (waited == pid) {
                return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
            }
            if (waited < 0 && errno != EINTR) {
                check(errno, "waitpid");
            }
            return {};
        });
    } catch (...) {
        kill(-pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
        throw;
    }
}
} // namespace feeds
