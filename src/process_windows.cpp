#include "process.hpp"
#include "platform.hpp"

#include <algorithm>
#include <array>
#include <cwchar>
#include <random>
#include <stdexcept>
#include <system_error>

#include <windows.h>

namespace feeds {
namespace {
[[noreturn]] void fail(const char *operation, DWORD error = GetLastError()) {
    throw std::system_error(static_cast<int>(error), std::system_category(), operation);
}

class Handle {
public:
    explicit Handle(HANDLE handle) : handle_(handle) {}
    ~Handle() {
        if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
        }
    }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;

    HANDLE get() const {
        return handle_;
    }

private:
    HANDLE handle_;
};

class InheritedHandles {
public:
    explicit InheritedHandles(std::span<HANDLE> handles) {
        SIZE_T size = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
        if (size == 0) {
            fail("measure process attribute list");
        }
        storage_.resize(size);

        if (!InitializeProcThreadAttributeList(get(), 1, 0, &size)) {
            fail("initialize process attribute list");
        }
        if (!UpdateProcThreadAttribute(get(), 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles.data(),
                                       handles.size_bytes(), nullptr, nullptr)) {
            const auto error = GetLastError();
            DeleteProcThreadAttributeList(get());
            fail("select child handles", error);
        }
    }
    ~InheritedHandles() {
        DeleteProcThreadAttributeList(get());
    }
    InheritedHandles(const InheritedHandles &) = delete;
    InheritedHandles &operator=(const InheritedHandles &) = delete;

    LPPROC_THREAD_ATTRIBUTE_LIST get() {
        return reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage_.data());
    }

private:
    std::vector<std::byte> storage_;
};

void append_argument(std::wstring &command, std::wstring_view argument) {
    if (!command.empty()) {
        command.push_back(L' ');
    }
    command.push_back(L'"');

    std::size_t backslashes = 0;
    for (const auto character : argument) {
        if (character == L'\\') {
            ++backslashes;
            continue;
        }
        command.append(character == L'"' ? backslashes * 2 + 1 : backslashes, L'\\');
        command.push_back(character);
        backslashes = 0;
    }

    command.append(backslashes * 2, L'\\');
    command.push_back(L'"');
}

std::wstring child_environment(const fs::path &runtime) {
    if (runtime.empty()) {
        return {};
    }

    struct Environment {
        LPWCH data = GetEnvironmentStringsW();
        ~Environment() {
            if (data != nullptr) {
                FreeEnvironmentStringsW(data);
            }
        }
    } environment;
    if (environment.data == nullptr) {
        fail("read process environment");
    }

    std::vector<std::wstring> variables;
    std::wstring path = L"PATH=" + runtime.native();
    for (const auto *entry = environment.data; *entry != L'\0'; entry += std::wcslen(entry) + 1) {
        if (_wcsnicmp(entry, L"PATH=", 5) == 0) {
            if (entry[5] != L'\0') {
                path += L';';
                path += entry + 5;
            }
        } else {
            variables.emplace_back(entry);
        }
    }
    variables.push_back(std::move(path));
    std::ranges::sort(variables, [](const auto &left, const auto &right) {
        return _wcsicmp(left.c_str(), right.c_str()) < 0;
    });

    std::wstring block;
    for (const auto &entry : variables) {
        block += entry;
        block.push_back(L'\0');
    }
    block.push_back(L'\0');
    return block;
}
} // namespace

TempDirectory::TempDirectory(const fs::path &parent) {
    std::random_device random;
    for (unsigned attempt = 0; attempt < 16; ++attempt) {
        std::string name = "ida-feeds";
        for (unsigned part = 0; part < 4; ++part) {
            name += '.' + std::to_string(random());
        }

        auto candidate = parent / name;
        if (fs::create_directory(candidate)) {
            path_ = std::move(candidate);
            return;
        }
    }
    throw std::runtime_error("Cannot allocate a temporary directory");
}

int run_process(std::span<const std::string> arguments, const fs::path &log, std::stop_token stop,
                std::chrono::seconds timeout, const std::function<bool()> &poll, const fs::path &runtime) {
    if (arguments.empty()) {
        throw std::invalid_argument("Process requires an executable");
    }
    if (stop.stop_requested()) {
        throw std::runtime_error("Cancelled");
    }

    const auto program = text_path(arguments.front());
    std::wstring command;
    for (const auto &argument : arguments) {
        append_argument(command, text_path(argument).native());
    }
    auto environment = child_environment(runtime);

    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    Handle input(CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &security,
                             OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (input.get() == INVALID_HANDLE_VALUE) {
        fail("redirect stdin");
    }
    Handle output(CreateFileW(log.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &security, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr));
    if (output.get() == INVALID_HANDLE_VALUE) {
        fail("redirect process output");
    }

    std::array handles{input.get(), output.get()};
    InheritedHandles inherited(handles);
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = input.get();
    startup.StartupInfo.hStdOutput = output.get();
    startup.StartupInfo.hStdError = output.get();
    startup.lpAttributeList = inherited.get();

    Handle job(CreateJobObjectW(nullptr, nullptr));
    if (job.get() == nullptr) {
        fail("create process job");
    }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
        fail("configure process job");
    }

    constexpr DWORD flags =
        EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED | CREATE_NO_WINDOW;
    PROCESS_INFORMATION child{};
    if (!CreateProcessW(program.c_str(), command.data(), nullptr, nullptr, TRUE, flags,
                        environment.empty() ? nullptr : environment.data(),
                        runtime.empty() ? nullptr : runtime.c_str(), &startup.StartupInfo, &child)) {
        fail("start process");
    }
    Handle process(child.hProcess);
    Handle thread(child.hThread);

    if (!AssignProcessToJobObject(job.get(), process.get())) {
        const auto error = GetLastError();
        TerminateProcess(process.get(), 1);
        WaitForSingleObject(process.get(), INFINITE);
        fail("assign process to job", error);
    }

    try {
        if (ResumeThread(thread.get()) == static_cast<DWORD>(-1)) {
            fail("resume process");
        }
        return monitor_process(arguments.front(), stop, timeout, poll, [&]() -> std::optional<int> {
            switch (WaitForSingleObject(process.get(), 0)) {
            case WAIT_TIMEOUT:
                return {};
            case WAIT_OBJECT_0: {
                DWORD code = 0;
                if (!GetExitCodeProcess(process.get(), &code)) {
                    fail("read process exit status");
                }
                return static_cast<int>(code);
            }
            default:
                fail("wait for process");
            }
        });
    } catch (...) {
        TerminateJobObject(job.get(), 1);
        WaitForSingleObject(process.get(), INFINITE);
        throw;
    }
}
} // namespace feeds
