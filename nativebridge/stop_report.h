#pragma once
#include "engine.h"

namespace a32bridge::nb {
struct StopContext {
    std::uint64_t frame=0,draws=0,glErrors=0,audioErrors=0,pendingJava=0;
    std::uint32_t command=0,slot=0;
    bool paused=false,surfaceLost=false;
    // Validation text from the adapter only. No guest strings, paths,
    // method arguments, pixel data or host addresses.
    std::string_view validation;
    std::string_view lastGraphics;
    std::string_view javaMethod,javaSignature;
    const GuestFault* previousFault=nullptr;
};

struct StopReport {
    // summary must fit in the Java exception and one Android log line.
    std::string summary,context,history;
    std::string line() const;
};
StopReport describeStop(const CpuResult& cpu,const StopContext& context);
// Called only by the installed game, with its private volume already
// mounted and locked. A journal error must not replace the guest failure.
int saveStop(const std::string& app,const StopReport& report) noexcept;
}
