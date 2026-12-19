#pragma once
#include "guest_memory.h"
#include "guest_file.h"
#include "memory_file.h"
#include "arm_signal.h"
#include <array>
#include <atomic>
#include <bitset>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace a32bridge {
class ArmEabi {
public:
    struct ThreadContext {
        std::array<std::uint32_t,16> registers{};
        std::array<std::uint32_t,64> vector_registers{};
        std::uint32_t cpsr=0,fpscr=0,thread_pointer=0,user_thread_pointer=0;
    };
    struct WaitResult { std::uint64_t index; std::uint32_t value; };
    enum class ScheduleResult { Resumed, Deadlock, IdleTimeout, SignalTerminated, SignalFrameFault };
    // Count scheduler sleeps between visible application frames. Other guests
    // have no presentation source and retain their cumulative idle limit.
    class IdleBudget {
    public:
        static constexpr auto limit=std::chrono::seconds{8};
        void observe(std::uint64_t frame) noexcept {
            if (frame>last_) { last_=frame;left_=limit; }
        }
        void charge(std::chrono::nanoseconds duration) noexcept { left_-=duration; }
        std::chrono::nanoseconds left() const noexcept { return left_; }
        bool presenting() const noexcept { return last_!=0; }
    private:
        std::uint64_t last_=0;
        std::chrono::nanoseconds left_=limit;
    };
    bool deferPresentation(std::chrono::steady_clock::time_point target);
    // Completion of a blocking host adapter call, not a Linux syscall.
    using HostCompletion=std::shared_ptr<const std::atomic_bool>;
    bool deferHostCall(HostCompletion done);
    void observePresentation(std::uint64_t frame) noexcept {
        if (memory_.isApplication()) idle_.observe(frame);
    }
    struct CpuFault {
        enum Kind { Unmapped, Protection, Backing, Alignment, Undefined, Breakpoint } kind;
        std::uint32_t address;
        bool write=false;
    };
    ArmEabi(GuestMemory& memory,std::uint32_t initial_break,std::uint32_t& thread_pointer,std::span<const GuestFile> files,
            std::string_view executable_path,std::span<const std::uint8_t> command_line,
            MemoryFile::PipeHoles pipe_holes=MemoryFile::PipeHoles::Packed);
    void dispatch(std::array<std::uint32_t,16>& registers);
    void enableUdp() noexcept { udp_enabled_=true; }
    void extendFiles(std::span<const GuestFile> files);
    std::uint32_t created_directories=0;
    bool isBeyondFileEnd(std::uint32_t address,std::size_t size) const;
    static bool isDynamicPage(std::uint32_t address,std::uint32_t limit=kGuestMemoryByteLimit) {
        const auto base=mappingBase(limit);
        return address>=base && address%kGuestPageSize==0 && address-base<limit;
    }
    ScheduleResult schedule(const ThreadContext& context);
    ScheduleResult deliverFault(const ThreadContext& context,CpuFault fault);
    const ThreadContext& context() const { return currentThread().context; }
    std::optional<WaitResult> takeWaitResult();
    std::uint32_t threadId() const { return currentThread().tid; }
    bool currentThreadExited() const { return currentThread().status==ThreadStatus::Free; }
    bool currentThreadWaiting() const { return currentThread().status==ThreadStatus::Waiting; }
    bool hasPeer() const { return live_threads_>1; }
    bool needsQuantum() const { return hasPeer() || timers_active_; }
    static constexpr std::uint32_t defaultQuantum=4096;
    std::uint64_t threadQuantum() const;
    // Guest ticks do not include host compilation. Bound that work separately
    // so a cold path cannot monopolize the executor while a mixer is waiting.
    // Recheck peers after 1/16 of a 4 ms audio buffer spent translating.
    bool translationSliceExpired(std::chrono::nanoseconds elapsed) const noexcept {
        return hasPeer() && idle_.presenting() && elapsed>=std::chrono::microseconds{250};
    }
    bool continueAfterQuantum();
    bool requestsSwitch() const { return switch_requested_; }
    std::size_t threads_created=1,peak_threads=1;
    std::uint32_t terminating_signal=0,signal_fault_address=0;
    std::uint64_t signals_delivered=0;
    int exit_status = -1;
    std::string stdout_text, stderr_text;
    std::uint64_t syscall_count = 0;
    std::vector<std::uint32_t> unsupported;
private:
    // Keep the original address space for existing guests. A larger
    // arena must not grow through JNI (0x40000000), handles or the stack.
    static constexpr std::uint32_t mappingBase(std::uint32_t limit) {
        return limit>kGuestApplicationByteLimit?0x80000000u:0x30000000u;
    }
    static_assert(kGuestLargeApplicationByteLimit<=0x40000000u);
    std::uint32_t mappingBase() const { return mappingBase(memory_.byteLimit()); }
    static constexpr std::uint32_t kHeapSize=2*1024*1024;
    static constexpr std::size_t kThreadLimit=16;
    static constexpr std::size_t kApplicationThreadLimit=64;
    // ARM Bionic's fd_set holds 1024 bits, split into 32-bit words.
    static constexpr std::size_t kDescriptorLimit=1024,kEpollLimit=256;
    static constexpr std::uint32_t kTransferLimit=INT32_MAX&~(kGuestPageSize-1);
    static constexpr std::size_t kOutputLimit=65536;
    static constexpr unsigned kAccessMode=3,kWriteOnly=1,kAppend=02000,kPathOnly=010000000;
    enum class ThreadStatus : std::uint8_t { Free, Runnable, Waiting };
    struct Deadline {
        std::uint64_t seconds;
        std::uint32_t nanos;
        int clock;
    };
    struct OpenFile;
    struct IoVector { std::uint32_t address,size; };
    struct PendingTransfer {
        std::shared_ptr<OpenFile> file;
        std::uint32_t number,address,size,fd;
        std::vector<IoVector> vectors{};
        std::uint32_t transferred=0,segment=0,segment_offset=0;
        // eventfd copies a word once, before waiting for room in the counter.
        std::optional<std::uint64_t> event_word{};
        bool tried_merge=false;
        std::uint32_t msg_flags=0,peer=0,peer_length=0;
        bool vectorized() const { return number==145 || number==146; }
        IoVector buffer(std::size_t index) const {
            return vectorized()?vectors[index]:IoVector{address,size};
        }
    };
    struct PollEntry { std::uint32_t fd; std::uint16_t events; };
    struct SelectSets {
        std::array<std::uint32_t,3> addresses;
        std::uint32_t bytes;
        bool timeval;
    };
    struct PendingPoll {
        std::variant<std::uint32_t,SelectSets> output;
        std::uint32_t timeout_address;
        bool wide;
        std::vector<PollEntry> entries;
        bool timeval() const {
            const auto* sets=std::get_if<SelectSets>(&output);
            return sets && sets->timeval;
        }
    };
    struct PendingEpoll {
        std::shared_ptr<OpenFile> file;
        std::uint32_t address,count;
    };
    struct PendingSignal { std::uint64_t set; std::uint32_t address; };
    struct PendingPresentation {};
    struct PendingSleep { std::uint32_t remainder; bool wide; };
    struct PendingCopy {
        enum class Kind { Send, Send64, Splice, Tee };
        std::shared_ptr<OpenFile> input,output;
        std::uint64_t position;
        std::uint32_t first_fd,offset_address,count;
        Kind kind;
        bool nonblocking;
        bool wide() const { return kind!=Kind::Send; }
        bool sendfile() const { return kind==Kind::Send || kind==Kind::Send64; }
    };
    struct SignalAction {
        std::uint32_t handler=0,flags=0,restorer=0;
        std::uint64_t mask=0;
    };
    struct SignalQueue {
        struct Entry { arm_signal::Info info; std::uint64_t sequence; };
        std::uint64_t mask=0;
        std::vector<Entry> entries;
        std::uint32_t push(const arm_signal::Info& info,std::uint64_t sequence,bool timer=false);
        std::uint64_t latest(std::uint64_t set) const;
        bool recordOverrun(std::uint64_t sequence);
        void discard(std::uint32_t number);
        Entry take(std::uint32_t number);
    };
    using PendingOperation=std::variant<std::monostate,PendingTransfer,PendingCopy,PendingPoll,PendingEpoll,PendingSignal,PendingSleep,PendingPresentation,HostCompletion>;
    struct Wait {
        std::uint32_t address,mask;
        std::uint64_t syscall_index;
        std::optional<Deadline> deadline;
        std::uint32_t timeout_result;
        PendingOperation operation;
        std::optional<std::uint64_t> saved_signal_mask;
    };
    // All guest threads run on one host executor. The sum for the process
    // includes threads whose slots have already been recycled.
    struct CpuUsage {
        enum Counter { RuntimeNs,UserUs,SystemUs,MinorFaults,MajorFaults,InputBlocks,
                       OutputBlocks,Voluntary,Involuntary,Count };
        std::array<std::uint64_t,Count> values{};
        void accumulate(const CpuUsage& now,const CpuUsage& start);
        static std::optional<CpuUsage> sample();
    };
    struct CpuClock {
        enum Kind { Profile,Virtual,Runtime } kind;
        std::uint32_t tid; // 0 for process time, otherwise a fixed guest TID.
    };
    // Guest CPUs have the same IDs as the executor's permitted CPUs when
    // the guest first requests placement. They are time-sliced on one JIT.
    using CpuMask=std::array<std::uint8_t,128>;
    struct Thread {
        ThreadContext context{};
        CpuUsage usage{};
        ThreadStatus status=ThreadStatus::Free;
        std::uint32_t tid=0,clear_tid=0,robust_list=0;
        CpuMask allowed{};
        unsigned cpu=0;
        int nice=0;
        std::uint32_t policy=0,rt_priority=0;
        std::uint32_t quantum=defaultQuantum;
        std::array<std::uint8_t,16> name{};
        std::uint64_t signal_mask=0;
        SignalQueue pending;
        std::array<std::uint32_t,3> signal_stack{0,2,0};
        std::optional<Wait> wait;
        std::optional<WaitResult> wait_result;
    };
    struct Spawn {
        std::size_t slot;
        std::uint32_t stack;
        std::optional<std::uint32_t> thread_pointer;
    };
    GuestMemory& memory_;
    std::uint32_t initial_break_;
    std::uint32_t break_;
    std::uint32_t& thread_pointer_;
    std::uint32_t personality_=0;
    std::uint32_t dumpable_=1;
    std::uint32_t creation_mask_=022;
    SignalQueue process_pending_;
    std::uint64_t signal_sequence_=0;
    std::array<SignalAction,64> signal_actions_{};
    std::uint32_t signal_return_page_=0;
    bool returning_from_signal_=false;
    // Reserve once to keep references stable. Only visit slots that have
    // actually been needed by this process at scheduler boundaries.
    std::vector<Thread> threads_;
    std::size_t running_=0,live_threads_=1;
    std::uint32_t process_id_,next_tid_;
    CpuMask available_cpus_{};
    std::size_t affinity_width_=0;
    void placeThread(Thread& thread);
    std::uint32_t affinity(const std::array<std::uint32_t,16>& registers);
    int executor_nice_=0;
    unsigned realtime_threads_=0;
    bool yielded_=false;
    void updateNice(Thread& thread,int nice);
    std::uint32_t setScheduler(const std::array<std::uint32_t,16>& registers);
    std::uint32_t priority(const std::array<std::uint32_t,16>& registers);
    std::optional<CpuUsage> cpu_origin_,cpu_slice_;
    void accountSwitch(std::size_t next);
    std::optional<CpuClock> resolveCpuClock(std::uint32_t clock);
    std::optional<CpuUsage> cpuUsage(std::uint32_t tid,const CpuUsage& sample);
    std::optional<std::uint64_t> cpuNanos(CpuClock clock,const CpuUsage& sample);
    std::uint32_t queryClock(const std::array<std::uint32_t,16>& registers);
    std::uint32_t resourceUsage(std::int32_t who,std::uint32_t address);
    std::uint32_t processTimes(std::uint32_t address);
    std::optional<int> leader_exit_status_;
    std::optional<Spawn> pending_spawn_;
    IdleBudget idle_;
    bool switch_requested_=false,barrier_registered_=false;
    Thread& currentThread() { return threads_[running_]; }
    const Thread& currentThread() const { return threads_[running_]; }
    Thread* findThread(std::uint32_t tid);
    std::uint32_t getRobustList(std::uint32_t tid,std::uint32_t head,std::uint32_t size);
    void releaseRobustList(const Thread& thread);
    std::uint32_t cloneThread(const std::array<std::uint32_t,16>& registers);
    void exitThread(int status,bool group);
    static void completeWait(Thread& thread,std::uint32_t value);
    std::uint32_t wake(std::uint32_t address,std::uint32_t limit,std::uint32_t mask);
    std::uint32_t requeue(const std::array<std::uint32_t,16>& registers,bool compare);
    static std::chrono::nanoseconds timeToDeadline(const Deadline& deadline);
    bool writeRemainder(std::uint32_t address,const Deadline& deadline,bool wide,bool expired,bool timeval=false);
    int readDeadline(std::uint32_t address,std::size_t width,int clock,bool absolute,Deadline& deadline,bool timeval=false);
    std::uint32_t sleep(const std::array<std::uint32_t,16>& registers);
    std::uint32_t park(std::uint32_t address,std::uint32_t mask,std::optional<Deadline> deadline,
                       std::uint32_t timeout_result,PendingOperation operation={},
                       std::optional<std::uint64_t> temporary_mask={});
    std::optional<std::uint32_t> resumeIo(Thread& thread,bool expired);
    std::optional<std::chrono::nanoseconds> ioDelay(const PendingOperation& io);
    std::optional<std::uint32_t> sendSignal(std::uint32_t tid,std::uint32_t signal,bool group,
                                           const arm_signal::Info* info=nullptr,std::uint64_t* queued=nullptr);
    std::optional<std::uint32_t> queueSignal(const std::array<std::uint32_t,16>& registers);
    std::optional<arm_signal::Info> dequeueSignal(Thread& thread,std::uint64_t set);
    std::uint32_t signalAction(const std::array<std::uint32_t,16>& registers);
    std::uint32_t signalMask(const std::array<std::uint32_t,16>& registers);
    std::uint32_t suspendSignal(const std::array<std::uint32_t,16>& registers);
    std::uint32_t signalStack(const std::array<std::uint32_t,16>& registers);
    bool prepareSignalReturnPage();
    ScheduleResult deliverSignal(Thread& thread);
    ScheduleResult enterHandler(Thread& thread,const arm_signal::Info& info,
                                arm_signal::FaultContext fault={});
    bool buildSignalFrame(Thread& thread,const SignalAction& action,const arm_signal::Info& info,
                          arm_signal::FaultContext fault);
    bool restoreSignalFrame(Thread& thread);
    void interruptWait(Thread& thread,const SignalAction& action);
    std::uint32_t pendingSignals(std::uint32_t address,std::uint32_t size);
    std::uint32_t waitSignal(const std::array<std::uint32_t,16>& registers);
    std::optional<std::uint32_t> receiveSignal(Thread& thread,const PendingSignal& wait);
    std::bitset<kGuestLargeApplicationByteLimit/kGuestPageSize> mapped_pages_;
    std::bitset<kGuestLargeApplicationByteLimit/kGuestPageSize> anonymous_pages_,wipe_on_fork_;
    std::uint32_t programBreak(std::uint32_t requested);
    std::uint32_t mapMemory(const std::array<std::uint32_t,16>& registers);
    std::uint32_t remapMemory(const std::array<std::uint32_t,16>& registers);
    std::uint32_t findMappingArea(std::uint32_t length) const;
    std::uint32_t unmapMemory(std::uint32_t address,std::uint32_t size);
    std::uint32_t protectMemory(std::uint32_t address,std::uint32_t size,std::uint32_t protection);
    std::uint32_t adviseMemory(std::uint32_t address,std::uint32_t size,std::uint32_t advice);
    std::uint32_t syncMemory(std::uint32_t address,std::uint32_t size,std::uint32_t flags);
    std::uint32_t nameMemory(const std::array<std::uint32_t,16>& registers);
    bool availableMappingPage(std::uint32_t address) const;
    bool inMappingArea(std::uint32_t address,std::uint64_t length) const;
    std::size_t mappingPageIndex(std::uint32_t address) const;

    enum class FileKind { Input, Output, Error, Null, Zero, Random, Regular, Directory, ProcText, Link,
                          PipeRead, PipeWrite, Event, Epoll, Timer, Signal, MemFile, Datagram };
    struct UdpSocket;
    struct EpollEntry {
        std::weak_ptr<OpenFile> target;
        std::uint32_t fd,events;
        std::uint64_t data;
        bool enabled;
        std::uint32_t reported=0;
        std::uint64_t read_sequence=0,write_sequence=0;
    };
    // Charge the shared pipe once. A parked syscall can outlive both fd numbers.
    struct PipeBudget { std::size_t available=kGuestMemoryByteLimit/kGuestPageSize; };
    std::shared_ptr<PipeBudget> pipe_budget_;
    struct Pipe {
        struct Page {
            std::shared_ptr<std::array<std::uint8_t,kGuestPageSize>> data;
            std::shared_ptr<const std::uint8_t> borrowed;
            std::uint32_t begin=0,end=0;
            const std::uint8_t* bytes() const { return (borrowed?borrowed.get():data->data())+begin; }
            std::shared_ptr<const std::uint8_t> pin() const {
                if (borrowed) return {borrowed,bytes()};
                return {data,bytes()};
            }
        };
        explicit Pipe(std::shared_ptr<PipeBudget> budget,std::size_t slots);
        ~Pipe();
        std::uint32_t resize(std::uint32_t bytes);
        std::uint32_t capacity() const { return pages.size()*kGuestPageSize; }
        bool full() const { return used==pages.size(); }
        Page& at(std::size_t i) { return pages[(head+i)%pages.size()]; }
        void consume(std::uint32_t length);
        std::shared_ptr<PipeBudget> budget;
        std::vector<Page> pages;
        std::size_t head=0,used=0,size=0;
        std::weak_ptr<OpenFile> reader,writer;
    };
    struct Timer {
        std::uint64_t next=0,period=0,expirations=0;
        int clock=0,configured_clock=0;
        std::optional<CpuClock> cpu{};
    };
    // Interval timers are shared by all threads of this guest process.
    std::array<Timer,3> interval_timers_{};
    struct PosixTimer {
        Timer time{};
        std::uint32_t signal=0,value=0,tid=0,overrun=0;
        // The queued sequence identifies a notification that can outlive
        // its arming. time.expirations counts only the current arming.
        std::uint64_t queued=0;
        bool active() const { return signal && time.next && !time.expirations; }
    };
    static constexpr std::size_t kTimerLimit=256;
    std::map<std::uint32_t,PosixTimer> posix_timers_;
    std::uint32_t next_timer_id_=0;
    bool timers_active_=false;
    void refreshTimers();
    std::optional<std::uint64_t> timerNow(const Timer& timer);
    int readTimerSpec(Timer& timer,std::uint32_t address,bool wide,bool absolute);
    int writeTimerSpec(const Timer& timer,std::uint32_t address,bool wide,std::uint64_t now);
    std::uint32_t createPosixTimer(const std::array<std::uint32_t,16>& registers);
    std::uint32_t posixTimer(const std::array<std::uint32_t,16>& registers);
    void consumeNotification(SignalQueue::Entry& entry);
    void discardNotifications(std::uint32_t signal);
    void detachTimers(std::uint32_t tid);
    std::uint32_t intervalTimer(const std::array<std::uint32_t,16>& registers);
    std::optional<std::chrono::nanoseconds> pollSignalTimers();
    void resumeIntervalTimer();
    // An open description can outlive the directory entry (unlink, or
    // replacement by rename). Subsequent opens share data but not offsets.
    struct NamedFile {
        std::string name;
        std::uint64_t inode;
        unsigned mode;
        std::shared_ptr<MemoryFile> data;
        bool linked=true;
    };
    struct OpenFile {
        FileKind kind;
        unsigned flags=0;
        std::span<const std::uint8_t> data{};
        std::uint64_t offset=0;
        std::uint64_t inode=1;
        std::string_view path{};
        std::shared_ptr<const std::string> snapshot{};
        std::shared_ptr<MemoryFile> memory_file{};
        std::shared_ptr<NamedFile> named{};
        std::string_view displayPath() const { return named?std::string_view{named->name}:path; }
        std::uint64_t length() const { return memory_file?memory_file->size():data.size(); }
        std::span<const std::uint8_t> readView(std::uint64_t start,std::uint32_t count) const;
        std::shared_ptr<Pipe> pipe{};
        std::shared_ptr<UdpSocket> udp{};
        // Edge-triggered registrations observe notifications independently,
        // including several descriptors referencing the same open file.
        std::uint64_t read_sequence=0,write_sequence=0;
        std::uint64_t event_value=0;
        std::uint64_t signal_set=0;
        bool semaphore=false;
        bool hasRecords() const {
            return kind==FileKind::Event || kind==FileKind::Timer || kind==FileKind::Signal;
        }
        std::vector<EpollEntry> interests{};
        std::size_t next_interest=0;
        Timer timer{};
    };
    struct Descriptor { std::shared_ptr<OpenFile> file; bool close_on_exec=false; };
    std::span<const GuestFile> files_;
    std::string_view executable_path_;
    std::span<const std::uint8_t> command_line_;
    MemoryFile::PipeHoles pipe_holes_;
    // Map keys own the names referenced by CLONE_FS peers and directory FDs.
    // Entries live until process exit, including after subsequent insertions.
    struct Directory {
        std::uint64_t inode;
        unsigned mode=0555;
        bool scratch=false;
        unsigned links=2;
        const GuestFile* root=nullptr;
    };
    std::map<std::string,Directory,std::less<>> directories_{
        {"/",{2}},{"/proc",{4}},{"/proc/self",{6}},{"/proc/self/fd",{7}},{"/dev",{8}},
        {"/sys",{0x2000000}},{"/sys/devices",{0x2000001}},{"/sys/devices/system",{0x2000002}},
        {"/sys/devices/system/cpu",{0x2000003}}};
    std::map<std::string,std::shared_ptr<NamedFile>,std::less<>> named_files_;
    struct MountInput { std::uint64_t inode; std::span<const std::uint8_t> bytes; };
    std::map<std::string,MountInput,std::less<>> mount_inputs_;
    void mountInputs(const GuestFile& root);
    std::size_t directory_name_bytes_=0,restored_directories_=0;
    std::shared_ptr<GuestStorage> storage_;
    bool namespace_dirty_=false,stored_mapping_=false;
    int publishMappings(std::uint32_t address,std::uint64_t end,bool durable);
    void restoreVolume();
    int publishVolume(bool durable=false) noexcept;
    int syncFile(const OpenFile& file,bool durable) noexcept;
    static constexpr std::size_t nodeLimit=4096,nameLimit=1024*1024;
    int createNamedFile(const std::string& path,unsigned mode,OpenFile& file);
    std::uint32_t unlinkFile(std::uint32_t dirfd,std::uint32_t path,unsigned flags);
    std::uint32_t renameFile(std::uint32_t from,std::uint32_t source,std::uint32_t to,
                             std::uint32_t destination,unsigned flags);
    int truncateFile(OpenFile& file,std::uint64_t size);
    bool writableVolume(const OpenFile& file) const;
    const Directory& directoryInfo(std::string_view path) const;
    std::uint32_t makeDirectory(std::uint32_t dirfd,std::uint32_t path,std::uint32_t mode);
    std::string_view working_directory_="/";
    std::array<Descriptor,kDescriptorLimit> descriptors_{};
    std::shared_ptr<MemoryFile::Budget> file_budget_;
    std::uint64_t next_memory_inode_=0x10000000;
    static constexpr std::uint32_t error(int code) { return static_cast<std::uint32_t>(-code); }
    std::optional<std::uint32_t> processSyscall(const std::array<std::uint32_t,16>& registers);
    std::optional<std::uint32_t> resourceLimit(const std::array<std::uint32_t,16>& registers);
    std::optional<std::uint32_t> futex(const std::array<std::uint32_t,16>& registers);
    std::optional<std::uint32_t> processControl(const std::array<std::uint32_t,16>& registers);
    std::optional<std::uint32_t> fileSyscall(const std::array<std::uint32_t,16>& registers);
    bool udp_enabled_=false;
    std::uint32_t udpSyscall(const std::array<std::uint32_t,16>& registers);
    std::uint32_t transferDatagram(PendingTransfer& request);
    std::uint32_t startDatagram(PendingTransfer request);
    static std::uint16_t udpPoll(const OpenFile& file);
    std::uint32_t udpAvailable(const OpenFile& file,std::uint32_t address);
    Descriptor* descriptor(std::uint32_t fd);
    std::uint32_t installDescriptor(std::uint32_t first,std::shared_ptr<OpenFile> file,bool close_on_exec);
    std::uint32_t duplicate(std::uint32_t source,std::uint32_t target,bool close_on_exec,bool exact);
    std::uint32_t controlDescriptor(std::uint32_t fd,std::uint32_t command,std::uint32_t argument);
    std::uint32_t recordLock(OpenFile&,unsigned command,std::uint32_t argument);
    int readPath(std::uint32_t dirfd,std::uint32_t address,std::string& path,bool create_directory=false);
    std::uint32_t changeDirectory(std::uint32_t value,bool by_fd);
    std::uint32_t getDirectory(std::uint32_t address,std::uint32_t size);
    struct ProcLink {
        std::string_view target;
        std::uint64_t inode;
        const OpenFile* file=nullptr;
    };
    std::optional<ProcLink> procLink(std::string_view path) const;
    std::optional<OpenFile> resolveFile(std::string_view path,bool follow=true) const;
    int resolvePathFile(std::uint32_t dirfd,std::uint32_t address,bool allow_empty,OpenFile& file,
                        bool follow=true);
    std::uint32_t openFile(std::uint32_t dirfd,std::uint32_t path,std::uint32_t flags,unsigned mode);
    std::uint32_t readLink(std::uint32_t dirfd,std::uint32_t path,std::uint32_t output,std::uint32_t size);
    std::uint32_t transfer(OpenFile& file,std::uint32_t buffer,std::uint32_t size,bool write,
                           std::uint64_t* position=nullptr);
    int importVectors(PendingTransfer& pending);
    std::uint32_t transferVector(PendingTransfer& pending,bool write,std::uint64_t* position=nullptr);
    std::uint32_t createPipe(std::uint32_t address,std::uint32_t flags);
    std::uint32_t createMemoryFile(std::uint32_t address,std::uint32_t flags);
    std::uint32_t copyFileRange(const std::array<std::uint32_t,16>& registers);
    std::uint32_t sendFile(const std::array<std::uint32_t,16>& registers);
    std::uint32_t spliceFiles(const std::array<std::uint32_t,16>& registers);
    std::optional<std::uint32_t> retryCopy(const PendingCopy& pending,std::uint32_t tid);
    std::uint32_t sendToPipe(const PendingCopy& pending,std::uint32_t tid);
    std::uint32_t pipeToPipe(const PendingCopy& pending,std::uint32_t tid);
    std::uint32_t pipeToFile(const PendingCopy& pending);
    int copyFileBytes(const OpenFile& source,std::uint64_t from,OpenFile& target,
                      std::uint64_t to,std::uint32_t bytes);
    std::optional<std::uint64_t> readFileOffset(std::uint32_t address,bool wide) const;
    bool writeFileOffset(std::uint32_t address,bool wide,std::uint64_t offset);
    std::uint32_t createEvent(std::uint32_t initial,std::uint32_t flags);
    std::uint32_t transferPipe(PendingTransfer& pending,std::uint32_t tid);
    template<class Byte> bool copyPipeBuffer(PendingTransfer& pending,std::span<Byte> bytes);
    void signalBrokenPipe(std::uint32_t tid);
    std::uint32_t transferRecords(PendingTransfer& pending,Thread& thread);
    std::uint32_t signalDescriptor(const std::array<std::uint32_t,16>& registers);
    std::uint32_t readSignalDescriptor(Thread& thread,std::uint64_t mask,IoVector dst);
    std::uint64_t readSequence(const OpenFile& file,const Thread& thread) const;
    std::uint32_t writeEvent(PendingTransfer& pending,IoVector source);
    std::uint32_t readEvent(PendingTransfer& pending);
    std::uint32_t createTimer(std::uint32_t clock,std::uint32_t flags);
    std::uint32_t updateTimer(const std::array<std::uint32_t,16>& registers);
    std::uint32_t transferTimer(OpenFile& file,std::uint32_t address,std::uint32_t size);
    static Deadline timerDeadline(const Timer& timer);
    static void advanceTimer(Timer& timer,std::uint64_t now);
    std::optional<std::chrono::nanoseconds> timerDelay(const OpenFile& file,std::uint32_t events) const;
    std::uint32_t retryTransfer(PendingTransfer& transfer,Thread& thread);
    std::uint32_t poll(const std::array<std::uint32_t,16>& registers);
    std::uint32_t selectDescriptors(const std::array<std::uint32_t,16>& registers);
    std::uint32_t waitPoll(PendingPoll request,std::optional<Deadline> deadline,std::optional<std::uint64_t> mask);
    int waitDeadline(std::uint32_t timeout,bool milliseconds,bool wide,std::optional<Deadline>& deadline);
    int readPollMask(std::uint32_t address,std::uint32_t size,std::optional<std::uint64_t>& mask) const;
    std::optional<std::uint32_t> pollReady(const PendingPoll& poll,const std::optional<Deadline>& deadline,
                                           bool expired,const Thread& thread);
    std::optional<std::uint32_t> selectReady(const PendingPoll& poll,const SelectSets& sets,bool expired,const Thread& thread);
    std::optional<std::uint32_t> pollArrayReady(const PendingPoll& poll,std::uint32_t address,bool expired,const Thread& thread);
    std::uint16_t pollMask(const OpenFile& file,const Thread& thread) const;
    std::uint32_t createEpoll(std::uint32_t flags);
    std::uint32_t controlEpoll(const std::array<std::uint32_t,16>& registers);
    std::uint32_t waitEpoll(const std::array<std::uint32_t,16>& registers);
    std::uint32_t epollEvents(const EpollEntry& interest,const Thread& thread) const;
    std::optional<std::uint32_t> epollReady(const PendingEpoll& epoll,bool expired,const Thread& thread);
    std::uint32_t readDirectory(OpenFile& file,std::uint32_t buffer,std::uint32_t size,bool wide);
    std::string formatMappings() const;
    int seekFile(OpenFile& file,std::int64_t offset,std::uint32_t whence);
    enum class StatLayout { Legacy,Wide,Extended };
    std::uint32_t getFileStat(const OpenFile& file,std::uint32_t address,StatLayout layout);
    std::uint32_t getFileSystemStat(std::uint32_t address,bool wide,bool memory_file=false);
};
}
