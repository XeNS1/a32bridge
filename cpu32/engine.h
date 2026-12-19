#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "elf32.h"
#include "frame_pacing.h"
#include "guest_file.h"

namespace a32bridge {
struct LoadedSharedObject;
constexpr std::uint32_t kCodeBase = 0x1000;
constexpr std::uint32_t kDataBase = 0x2000;
constexpr std::uint32_t kReturnTrap = 0x1ffc;
constexpr std::uint32_t kMemoryEnd = 0x4000;
constexpr std::uint32_t kFunctionReturnTrap = 0x60000000;
constexpr std::size_t kMaxCallWords=16;

struct GuestState {
    std::array<std::uint32_t, 16> registers{};
    std::uint32_t cpsr = 0x10;
};
struct GuestSyscall {
    std::uint32_t number,pc,result,tid;
    std::array<std::uint32_t,6> arguments;
    bool completed;
};

// A signal handler can resume the guest or exit from a different image.
// Preserve the point of origin separately when tracing a Linux process.
struct GuestLocation {
    std::uint32_t address=0;
    std::string image;
    std::uint64_t offset=0;
    std::uint8_t permissions=0;
};
// Optional statistical sampling for one runElf. Observe the active guest
// thread after a JIT return, without changing the guest's quantum or IR.
class GuestTickObserver {
public:
    static constexpr std::uint64_t interval=1000003;
    virtual void observe(std::uint32_t tid,const GuestLocation& pc,const GuestLocation& lr)=0;
    virtual ~GuestTickObserver()=default;
};
struct GuestFault {
    std::uint32_t tid;
    std::uint64_t syscall_count;
    std::string reason;
    GuestLocation instruction,caller,target;
    bool write;
};
// Sample on the executor thread, e.g. at a presentation. These counters
// span all resume calls for one ELF process. JIT timings are ARM64-only.
struct ExecutionCounters {
    std::uint64_t ticks=0,code_fetches=0,data_callbacks=0,schedules=0,syscalls=0;
    std::uint64_t blocks=0,generated_bytes=0,cache_clears=0,translation_ns=0;
};
struct CpuResult {
    GuestState state;
    std::string stop_reason;
    std::uint64_t ticks = 0;
    std::uint64_t code_fetches = 0;
    std::uint64_t data_callbacks = 0;
    std::uint32_t fault_address = 0, fpscr = 0;
    std::string pc_image;
    std::uint64_t pc_offset=0;
    // Diagnostic locations for a traced ELF stop. At a private SVC the
    // architectural PC already points past the instruction. Keep the
    // verified call site as well as the return address in LR.
    std::uint32_t stop_tid=0;
    GuestLocation svc_site,caller;
    std::size_t peak_bytes=0;
    std::array<std::uint8_t, kMemoryEnd> memory{};
    int exit_status = -1;
    std::string stdout_text, stderr_text;
    std::uint64_t syscall_count = 0;
    std::uint32_t created_directories = 0;
    std::size_t threads_created = 0, peak_guest_threads = 0;
    std::uint32_t terminating_signal = 0;
    std::uint64_t signals_delivered = 0;
    std::vector<std::uint32_t> unsupported_syscalls;
    std::vector<GuestSyscall> syscall_trace,unsupported_trace;
    std::vector<GuestFault> fault_trace;
    std::uint64_t runtime_ms=0;
};
class GuestCallBridge {
public:
    virtual ~GuestCallBridge() = default;
    virtual bool dispatch(std::uint32_t immediate,std::array<std::uint32_t,16>& registers,
                          GuestMemory& memory) = 0;
    // Called after execution stops, while temporary guest mappings are still accessible.
    virtual void finishCall(GuestMemory&) noexcept {}
};

// Optional read-only execution counters. A point identifies an instruction
// in one guest file by file offset, with bit zero denoting Thumb as in ELF.
// Hits count visits to a PC, including when its condition evaluates false.
class GuestCodeProfile {
public:
    struct Point {
        std::uint32_t offset;
        std::uint64_t hits=0,firstFrame=0,lastFrame=0,lastOrder=0;
        // Opt-in at verified return sites only. Never retain pointers or raw
        // register contents. Values outside the status range stay unknown.
        bool observeStatus=false;
        static constexpr std::uint16_t unknown=256;
        std::uint16_t firstStatus=unknown,lastStatus=unknown;
    };
    static constexpr std::size_t capacity=160;
    GuestCodeProfile(std::string image,std::span<const std::uint32_t> offsets);
    std::span<const Point> points() const noexcept { return points_; }
    std::size_t index(std::string_view image,std::uint64_t offset,bool thumb) const noexcept;
    void watchStatus(std::uint32_t offset);
    void visit(std::size_t index,std::uint64_t frame,std::uint32_t status=Point::unknown) noexcept;
private:
    std::string image_;
    std::vector<Point> points_;
    std::uint64_t order_=0;
};

// Optional AAPCS entry with arguments (slot, guest address, element count).
// Keep the extent separate from profiling and never substitute a host pointer.
// A subsequent binding on the same thread supersedes the previous one.
struct GuestBufferSource {
    std::string image;
    std::uint32_t offset,slot;
    struct View {
        std::uint32_t tid=0,address=0,elements=0;
    };
    void bind(std::uint32_t tid,std::uint32_t which,std::uint32_t address,std::uint32_t count) noexcept {
        auto& v=pending[tid%pending.size()];
        if (which==slot) v={tid,address,count};
        else if (v.tid==tid) v={};
    }
    View take(std::uint32_t tid) noexcept {
        auto& v=pending[tid%pending.size()];
        if (!tid || v.tid!=tid) return {};
        const auto result=v;
        v={};
        return result;
    }
    // Fixed storage on the executor. A collision can only drop an extent.
    std::array<View,8> pending{};
};

// Opt-in ABI for libraries loaded by the guest ELF interpreter. Nonzero SVCs
// are separate from Linux syscalls. Handles and state belong to this process.
class GuestProcessBridge {
public:
    virtual bool allowUdp() const noexcept { return false; }
    // Optional. A host presenter can pace the caller of the current private
    // SVC while allowing the other threads of this ELF process to run.
    FramePacer framePacer;
    // Optional completion flag published by a blocking host adapter. Only
    // the issuing guest pthread waits. Consume once at the end of its SVC.
    std::shared_ptr<const std::atomic_bool> hostCompletion;
    static constexpr unsigned gameCacheMiB=128;
    // Called at executor boundaries. A controlled experiment can stop after
    // observing the requested number of completed frames.
    virtual bool complete() const noexcept { return false; }
    // Only ElfSession honours this at the end of a successful private SVC.
    // It returns to the caller without destroying the guest process.
    virtual bool yieldRequested() const noexcept { return false; }
    static constexpr unsigned defaultSeconds=45,maxSeconds=180;
    // Only an explicitly extended application run can request more than
    // the normal 20 billion ticks. The wall deadline is checked separately.
    static constexpr std::uint64_t applicationBudget(unsigned seconds) noexcept {
        if (!seconds || seconds>maxSeconds) return 0;
        return 20000000000ull*(seconds>defaultSeconds?seconds:defaultSeconds)/defaultSeconds;
    }
    virtual unsigned timeLimitSeconds() const noexcept { return defaultSeconds; }
    // Monotonic count of successful presentations, observed at wait points.
    virtual std::uint64_t presentedFrames() const noexcept { return 0; }
    // The table stays fixed during runElf and belongs to its caller.
    virtual GuestCodeProfile* codeProfile() noexcept { return nullptr; }
    // Optional, process-owned for the same lifetime as the loaded ELF.
    virtual GuestBufferSource* bufferSource() noexcept { return nullptr; }
    // Optional diagnostics receive one entry per traced call. For parked
    // threads "completed" is false until the later scheduler wake-up.
    virtual void observeSyscall(const GuestSyscall&,const GuestMemory&) {}
    // The host executor survives a guest pthread exit. Its TLS destructors
    // will not run on their own at the guest's scheduling boundary.
    virtual void threadExited(std::uint32_t tid) = 0;
    virtual ~GuestProcessBridge() = default;
    virtual bool dispatch(std::uint32_t immediate, std::uint32_t tid,
                          std::array<std::uint32_t,16>& registers, GuestMemory& memory) = 0;
};

// One CPU executor. ELF mode time-slices guest threads through the ARM EABI dispatcher.
// Guest addresses are checked offsets, never cast into host pointers.
class CpuEngine {
public:
    enum class ExecutionMode { Checked, Optimized };
    explicit CpuEngine(ExecutionMode mode = ExecutionMode::Optimized,unsigned cacheMiB=16);
    ExecutionCounters counters() const noexcept;
    ~CpuEngine();
    CpuResult run(std::span<const std::uint8_t> code, const GuestState& initial,
                  std::uint64_t tick_budget);
    CpuResult runElf(LoadedElf image, std::uint64_t tick_budget, std::span<const GuestFile> files={},
                     bool trace_syscalls=false, GuestProcessBridge* bridge=nullptr,GuestTickObserver* observer=nullptr);
    void initializeSharedObject(LoadedSharedObject& image);
    void finalizeSharedObject(LoadedSharedObject& image);
    // AAPCS base words: first four in r0-r3, remaining words at checked SP.
    // Caller supplies alignment/padding and reserves stack space. Preserves memory.
    CpuResult call(GuestMemory& memory, std::uint32_t entry, std::uint32_t stack_pointer,
                   std::span<const std::uint32_t> arguments, std::uint64_t tick_budget,
                   GuestCallBridge* bridge=nullptr);
private:
    friend class ElfSession;
    class Impl;
    std::unique_ptr<Impl> impl_;
};

// One Bionic process shared by successive loader and JNI calls. A caller
// owns the bridge and serializes resume calls. Images and backing files
// live until the session is destroyed. Only a bridge_yield can be resumed.
class ElfSession {
public:
    ElfSession(LoadedElf image,std::vector<GuestFile> files,GuestProcessBridge& bridge,
               bool trace=false,CpuEngine::ExecutionMode mode=CpuEngine::ExecutionMode::Optimized,
               unsigned cacheMiB=16);
    ExecutionCounters counters() const noexcept;
    ~ElfSession();
    CpuResult resume(std::uint64_t tick_budget);
    // Android creates the Activity and AssetManager after loading JNI
    // libraries. Attach those read-only resources without relinking.
    void attachFiles(std::vector<GuestFile> resources);
    static constexpr std::size_t resourceLimit=256;
private:
    // ArmEabi borrows the executable path and command line. Its memory
    // moves to the executor, the other fields remain valid across yields.
    LoadedElf image_;
    std::vector<GuestFile> files_;
    std::size_t initialFiles_=0;
    std::unique_ptr<CpuEngine::Impl> impl_;
    GuestState initial_;
    enum class State { New, Busy, Suspended, Finished } state_=State::New;
};
}
