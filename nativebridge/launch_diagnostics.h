#pragma once
#include "engine.h"
#include <array>
#include <optional>

// Per-session, read-only diagnostics for a launch through the real Activity.
// No guest strings, file names, socket data or Java arguments enter the log.
namespace a32bridge::nb {
void log(const char* format,...) __attribute__((format(printf,1,2)));
class LaunchDiagnostics {
    using Count=unsigned long long;
    using Word=std::uint32_t;
    static constexpr auto capacity=GuestCodeProfile::capacity;
    std::optional<GuestCodeProfile> code_;
    std::array<std::string_view,capacity> labels_{};
    std::array<Count,capacity> previous_{};
    struct Outcome { Count yes=0,no=0; };
    Outcome ready_,network_,permission_,callback_;
    Count boundary_=0,requests_=0,updates_=0,events_=0;
    Count sockets_=0,connects_=0,networkErrors_=0,unsupported_=0,omitted_=0;
    struct Io {
        std::string_view area{};
        Word syscall=0,error=0;
        Count first=0,last=0,hits=0,reported=0;
    };
    std::array<Io,48> io_{};
    void observeIo(std::string_view area,Word number,Word error,Count frame) noexcept;
    void emitPoints(Count frame) noexcept;
public:
    void prepare(std::span<const std::uint8_t> image);
    GuestCodeProfile* profile() noexcept { return code_?&*code_:nullptr; }
    void syscall(const GuestSyscall& e,const GuestMemory& memory,Count frame) noexcept;
    void java(std::string_view name,bool value,Count frame) noexcept;
    void lifecycle(Word type,bool granted,Count frame) noexcept;
    void presented(Count frame) noexcept;
    void report(const char* reason,Count frame) noexcept;
};
}
