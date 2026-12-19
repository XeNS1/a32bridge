#include "elf_header.h"
#include "json_string.h"

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <fcntl.h>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <sys/mman.h>
#include <sys/utsname.h>
#include <unistd.h>

#if defined(__ANDROID__)
#include <sys/system_properties.h>
#endif

namespace {
using a32bridge::diagnostic::ElfHeaderResult;
constexpr std::string_view kRuntimeVersion = "0.1.0";

class FileDescriptor {
public:
    explicit FileDescriptor(int fd) noexcept : fd_(fd) {}
    ~FileDescriptor() { if (fd_ >= 0) (void)::close(fd_); }
    FileDescriptor(const FileDescriptor&) = delete;
    FileDescriptor& operator=(const FileDescriptor&) = delete;
    [[nodiscard]] int get() const noexcept { return fd_; }
private:
    int fd_;
};

class Mapping {
public:
    Mapping(void* address, std::size_t size) noexcept : address_(address), size_(size) {}
    ~Mapping() { if (address_ != MAP_FAILED) (void)::munmap(address_, size_); }
    Mapping(const Mapping&) = delete;
    Mapping& operator=(const Mapping&) = delete;
    [[nodiscard]] void* get() const noexcept { return address_; }
    bool release() noexcept {
        if (::munmap(address_, size_) != 0) return false;
        address_ = MAP_FAILED;
        return true;
    }
private:
    void* address_;
    std::size_t size_;
};

std::string_view CompileArch() noexcept {
#if defined(__aarch64__)
    return "aarch64";
#elif defined(__arm__)
    return "arm";
#elif defined(__x86_64__)
    return "x86_64";
#elif defined(__i386__)
    return "x86";
#elif defined(__riscv)
    return "riscv";
#else
    return "unknown";
#endif
}

void JsonString(std::ostream& out, std::string_view value) {
    a32bridge::diagnostic::WriteJsonString(out, value);
}

template <typename T>
void JsonNumber(std::ostream& out, const std::optional<T>& value) {
    if (value) out << static_cast<long long>(*value);
    else out << "null";
}

void JsonText(std::ostream& out, const std::optional<std::string>& value) {
    if (value) JsonString(out, *value);
    else out << "null";
}

void JsonErrno(std::ostream& out, int error) {
    if (error == 0) {
        out << "null";
        return;
    }
    out << "{\"number\":" << error << ",\"message\":";
    JsonString(out, std::strerror(error));
    out << '}';
}

struct FileProbe {
    const char* path;
    std::string_view status;
    int error = 0;
    ElfHeaderResult header;
};

FileProbe ProbeElf(const char* path) {
    FileProbe result{path, "unreadable", 0, {}};
    FileDescriptor file(::open(path, O_RDONLY | O_CLOEXEC));
    if (file.get() < 0) {
        result.error = errno;
        if (errno == ENOENT || errno == ENOTDIR) result.status = "missing";
        return result;
    }
    std::array<std::byte, 64> buffer{};
    std::size_t size = 0;
    while (size < buffer.size()) {
        const auto count = ::read(file.get(), buffer.data() + size, buffer.size() - size);
        if (count < 0) {
            if (errno == EINTR) continue;
            result.error = errno;
            return result;
        }
        if (count == 0) break;
        size += static_cast<std::size_t>(count);
    }
    result.header = a32bridge::diagnostic::ParseElfHeader(
        std::span<const std::byte>(buffer.data(), size));
    result.status = result.header.valid ? "valid" : "invalid";
    return result;
}

struct SelinuxProbe {
    std::string_view mode = "unknown";
    std::optional<std::string> raw;
    int error = 0;
};

SelinuxProbe ProbeSelinux() {
    SelinuxProbe result;
    FileDescriptor file(::open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC));
    if (file.get() < 0) {
        result.error = errno;
        return result;
    }
    std::array<char, 16> buffer{};
    ssize_t count;
    do {
        count = ::read(file.get(), buffer.data(), buffer.size());
    } while (count < 0 && errno == EINTR);
    if (count < 0) {
        result.error = errno;
        return result;
    }
    result.raw = std::string(buffer.data(), static_cast<std::size_t>(count));
    std::string_view value = *result.raw;
    while (!value.empty() && (value.back() == '\n' || value.back() == '\r' ||
                              value.back() == ' ' || value.back() == '\t')) {
        value.remove_suffix(1);
    }
    if (value == "1") result.mode = "enforcing";
    if (value == "0") result.mode = "permissive";
    return result;
}

constexpr std::array<const char*, 14> kPropertyNames{
    "ro.build.version.sdk", "ro.build.version.release", "ro.build.fingerprint",
    "ro.lineage.version", "ro.vendor.build.version.sdk", "ro.product.cpu.abilist",
    "ro.product.cpu.abilist32", "ro.product.cpu.abilist64", "ro.zygote",
    "ro.dalvik.vm.native.bridge", "ro.dalvik.vm.isa.arm", "ro.dalvik.vm.isa.arm64",
    "ro.product.model", "ro.soc.model"
};

std::optional<std::string> AndroidProperty(const char* name) {
#if defined(__ANDROID__)
    const auto* property = __system_property_find(name);
    if (property == nullptr) return std::nullopt;
    struct ReadContext {
        std::optional<std::string> value;
        std::exception_ptr failure;
    } context;
    // Read-only properties can exceed PROP_VALUE_MAX. The callback API (API 26+)
    // supplies the full value; no C++ exception may cross its C ABI boundary.
    __system_property_read_callback(property,
        [](void* cookie, const char*, const char* value, std::uint32_t) noexcept {
            auto* read = static_cast<ReadContext*>(cookie);
            try {
                read->value.emplace(value == nullptr ? "" : value);
            } catch (...) {
                read->failure = std::current_exception();
            }
        }, &context);
    if (context.failure) std::rethrow_exception(context.failure);
    return context.value;
#else
    (void)name;
#endif
    return std::nullopt;
}

struct SelftestResult {
    std::string_view status = "skipped";
    std::string_view reason = "host_arch_is_not_aarch64";
    std::optional<int> actual_return;
    std::string_view failed_stage;
    int error = 0;
};

SelftestResult HostCodeCacheSelftest(long page_size) {
    SelftestResult result;
#if defined(__aarch64__)
    result.status = "failed";
    result.reason = "";
    if (page_size <= 0) {
        result.failed_stage = "page_size";
        return result;
    }
    // BTI c; MOV W0, #42; RET. This is host A64 code written by the diagnostic,
    // not translated ARM32 and not a NativeBridge/JNI test.
    constexpr std::array<std::uint32_t, 3> code{0xd503245f, 0x52800540, 0xd65f03c0};
    const auto size = static_cast<std::size_t>(page_size);
    Mapping mapping(::mmap(nullptr, size, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), size);
    if (mapping.get() == MAP_FAILED) {
        result.failed_stage = "mmap_rw";
        result.error = errno;
        return result;
    }
    std::memcpy(mapping.get(), code.data(), sizeof(code));
    auto* begin = static_cast<char*>(mapping.get());
    __builtin___clear_cache(begin, begin + sizeof(code));
    if (::mprotect(mapping.get(), size, PROT_READ | PROT_EXEC) != 0) {
        result.failed_stage = "mprotect_rx";
        result.error = errno;
        return result;
    }
    const auto function = reinterpret_cast<int (*)()>(mapping.get());
    result.actual_return = function();
    if (*result.actual_return != 42) {
        result.failed_stage = "execute_return42";
        return result;
    }
    if (!mapping.release()) {
        result.failed_stage = "munmap";
        result.error = errno;
        return result;
    }
    result.status = "passed";
#else
    (void)page_size;
#endif
    return result;
}

void WriteElfProbe(std::ostream& out, const FileProbe& probe) {
    out << "{\"path\":";
    JsonString(out, probe.path);
    out << ",\"status\":";
    JsonString(out, probe.status);
    out << ",\"errno\":";
    JsonErrno(out, probe.error);
    out << ",\"header\":";
    if (probe.status == "missing" || probe.status == "unreadable") {
        out << "null}";
        return;
    }
    const auto& header = probe.header;
    out << "{\"class_id\":";
    JsonNumber(out, header.elf_class);
    out << ",\"class\":";
    if (header.elf_class) JsonString(out, a32bridge::diagnostic::ElfClassName(*header.elf_class));
    else out << "null";
    out << ",\"machine_id\":";
    JsonNumber(out, header.machine);
    out << ",\"machine\":";
    if (header.machine) JsonString(out, a32bridge::diagnostic::ElfMachineName(*header.machine));
    else out << "null";
    out << ",\"data_encoding_id\":";
    JsonNumber(out, header.data_encoding);
    out << ",\"endian\":";
    if (header.data_encoding) JsonString(out, a32bridge::diagnostic::ElfEndianName(*header.data_encoding));
    else out << "null";
    out << ",\"type_id\":";
    JsonNumber(out, header.type);
    out << ",\"header_size\":";
    JsonNumber(out, header.header_size);
    out << ",\"error\":";
    if (header.error.empty()) out << "null";
    else JsonString(out, header.error);
    out << "}}";
}

int Diagnose() {
    errno = 0;
    const auto page_size = ::sysconf(_SC_PAGESIZE);
    const auto page_size_error = page_size > 0 ? 0 : errno;
    struct utsname kernel{};
    const bool have_uname = ::uname(&kernel) == 0;
    const auto uname_error = have_uname ? 0 : errno;
    const auto selinux = ProbeSelinux();
    constexpr std::array<const char*, 6> paths{
        "/system/bin/app_process32", "/system/bin/app_process64",
        "/apex/com.android.runtime/bin/linker", "/apex/com.android.runtime/lib/bionic/libc.so",
        "/apex/com.android.art/lib/libart.so", "/apex/com.android.art/lib64/libnativebridge.so"
    };
    std::array<FileProbe, paths.size()> probes{};
    for (std::size_t index = 0; index < paths.size(); ++index) probes[index] = ProbeElf(paths[index]);
    std::array<std::optional<std::string>, kPropertyNames.size()> properties;
    for (std::size_t index = 0; index < properties.size(); ++index) properties[index] = AndroidProperty(kPropertyNames[index]);
    const auto selftest = HostCodeCacheSelftest(page_size);
    const bool failed = selftest.status == "failed";
    auto& out = std::cout;
    out << "{\"schema_version\":1,\"runtime_version\":";
    JsonString(out, kRuntimeVersion);
    out << ",\"scope\":\"delivery-and-host-code-cache-diagnostic\",\"status\":";
    JsonString(out, failed ? "error" : "ok");
    out << ",\"guest_translation_tested\":false,\"nativebridge_tested\":false,\"runtime\":{\"pointer_bits\":"
        << sizeof(void*) * 8 << ",\"sizeof_void_pointer\":" << sizeof(void*) << ",\"compile_arch\":";
    JsonString(out, CompileArch());
    out << ",\"runtime_arch\":";
    if (have_uname) JsonString(out, kernel.machine);
    else out << "null";
    out << ",\"page_size\":";
    if (page_size > 0) out << page_size;
    else out << "null";
    out << ",\"page_size_errno\":";
    JsonErrno(out, page_size_error);
    out << ",\"uid\":" << ::getuid() << ",\"euid\":" << ::geteuid() << ",\"android_build\":";
#if defined(__ANDROID__)
    out << "true";
#else
    out << "false";
#endif
    out << "},\"kernel\":";
    if (have_uname) {
        out << "{\"sysname\":"; JsonString(out, kernel.sysname);
        out << ",\"release\":"; JsonString(out, kernel.release);
        out << ",\"version\":"; JsonString(out, kernel.version);
        out << ",\"machine\":"; JsonString(out, kernel.machine);
        out << '}';
    } else out << "null";
    out << ",\"uname_errno\":";
    JsonErrno(out, uname_error);
    out << ",\"selinux\":{\"mode\":";
    JsonString(out, selinux.mode);
    out << ",\"raw\":";
    JsonText(out, selinux.raw);
    out << ",\"errno\":";
    JsonErrno(out, selinux.error);
    out << "},\"android_properties\":{";
    for (std::size_t index = 0; index < properties.size(); ++index) {
        if (index != 0) out << ',';
        JsonString(out, kPropertyNames[index]);
        out << ':';
        JsonText(out, properties[index]);
    }
    out << "},\"elf_probes\":[";
    for (std::size_t index = 0; index < probes.size(); ++index) {
        if (index != 0) out << ',';
        WriteElfProbe(out, probes[index]);
    }
    out << "],\"selftest\":{\"name\":\"host_aarch64_wx_return42\",\"status\":";
    JsonString(out, selftest.status);
    out << ",\"reason\":";
    if (selftest.reason.empty()) out << "null";
    else JsonString(out, selftest.reason);
    out << ",\"expected_return\":42,\"actual_return\":";
    JsonNumber(out, selftest.actual_return);
    out << ",\"failed_stage\":";
    if (selftest.failed_stage.empty()) out << "null";
    else JsonString(out, selftest.failed_stage);
    out << ",\"errno\":";
    JsonErrno(out, selftest.error);
    out << ",\"uses_rwx_mapping\":false,\"executes_guest_code\":false}}\n";
    out.flush();
    return failed ? 1 : 0;
}

void Usage(std::FILE* output) {
    std::fputs("Usage: a32diag [--json | --help | --version]\n"
               "Default: read diagnostics and test host AArch64 RW -> RX code returning 42.\n"
               "No guest translation or NativeBridge initialization is performed.\n", output);
}

} // namespace

int main(int argc, char** argv) {
    if (argc > 2) {
        std::fputs("a32diag: too many arguments\n", stderr);
        Usage(stderr);
        return 2;
    }
    if (argc == 2) {
        const std::string_view argument(argv[1]);
        if (argument == "--help") { Usage(stdout); return 0; }
        if (argument == "--version") { std::puts("a32diag 0.1.0"); return 0; }
        if (argument != "--json") {
            std::fputs("a32diag: unsupported argument\n", stderr);
            Usage(stderr);
            return 2;
        }
    }
    try {
        return Diagnose();
    } catch (const std::exception&) {
        std::fputs("{\"schema_version\":1,\"runtime_version\":\"0.1.0\",\"status\":\"error\","
                   "\"fatal_error\":\"diagnostic_collection_failed\"}\n", stdout);
        return 1;
    }
}
