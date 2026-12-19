#include "engine.h"

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <chrono>
#include <optional>
#include <stdexcept>
#include "arm_eabi.h"
#include "shared_object.h"
#include "profile_ir.h"
#include "dynarmic/interface/A32/a32.h"
#include "dynarmic/interface/A32/coprocessor.h"
#include "dynarmic/interface/exclusive_monitor.h"

namespace a32bridge {
namespace {
constexpr auto kScheduleThread=Dynarmic::HaltReason::UserDefined2;
// With one tick per instruction the final block overruns a slice by at most 63 ticks.
constexpr std::uint32_t kMaxBlockInstructions = 64;
constexpr std::array<std::uint8_t,4> kReturnInstruction{0x32,0x0a,0x00,0xef};
// The generated instructions address only these two emulated guest registers.
class GuestThreadCp15 final : public Dynarmic::A32::Coprocessor {
public:
    using Reg=Dynarmic::A32::CoprocReg;
    std::uint32_t read_only=0,user=0;

    CallbackOrAccessOneWord CompileGetOneWord(bool two,unsigned op,Reg crn,Reg crm,unsigned op2) override {
        if (!isThreadRegister(two,op,crn,crm)) return std::monostate{};
        if (op2==2) return &user;
        if (op2==3) return &read_only;
        return std::monostate{};
    }
    CallbackOrAccessOneWord CompileSendOneWord(bool two,unsigned op,Reg crn,Reg crm,unsigned op2) override {
        if (op2==2 && isThreadRegister(two,op,crn,crm)) return &user;
        return std::monostate{};
    }
    std::optional<Callback> CompileInternalOperation(bool,unsigned,Reg,Reg,Reg,unsigned) override { return std::nullopt; }
    CallbackOrAccessTwoWords CompileSendTwoWords(bool,unsigned,Reg) override { return std::monostate{}; }
    CallbackOrAccessTwoWords CompileGetTwoWords(bool,unsigned,Reg) override { return std::monostate{}; }
    std::optional<Callback> CompileLoadWords(bool,bool,Reg,std::optional<std::uint8_t>) override { return std::nullopt; }
    std::optional<Callback> CompileStoreWords(bool,bool,Reg,std::optional<std::uint8_t>) override { return std::nullopt; }
private:
    static bool isThreadRegister(bool two,unsigned op,Reg crn,Reg crm) {
        return !two && op==0 && crn==Reg::C13 && crm==Reg::C0;
    }
};
}

GuestCodeProfile::GuestCodeProfile(std::string image,std::span<const std::uint32_t> offsets)
    :image_(std::move(image)) {
    if (image_.empty() || offsets.empty() || offsets.size()>capacity)
        throw std::invalid_argument("Invalid guest profile size or image");
    for (auto offset:offsets) {
        if ((offset&3)==2 || (!points_.empty() && points_.back().offset>=offset))
            throw std::invalid_argument("Expected ordered, aligned guest profile points");
        points_.push_back({offset});
    }
}
std::size_t GuestCodeProfile::index(std::string_view image,std::uint64_t offset,bool thumb) const noexcept {
    if (image!=image_ || offset>UINT32_MAX || (offset&1)) return capacity;
    const auto key=static_cast<std::uint32_t>(offset)|std::uint32_t{thumb};
    auto it=std::lower_bound(points_.begin(),points_.end(),key,
                             [](const Point& p,auto value){return p.offset<value;});
    return it!=points_.end() && it->offset==key?static_cast<std::size_t>(it-points_.begin()):capacity;
}
void GuestCodeProfile::watchStatus(std::uint32_t offset) {
    const auto site=index(image_,offset,false);
    if (site>=points_.size() || order_) throw std::invalid_argument("Invalid A32 status site");
    points_[site].observeStatus=true;
}
void GuestCodeProfile::visit(std::size_t index,std::uint64_t frame,std::uint32_t status) noexcept {
    if (index>=points_.size()) return;
    auto& p=points_[index];
    if (p.observeStatus) {
        p.lastStatus=status<Point::unknown?static_cast<std::uint16_t>(status):Point::unknown;
        if (!p.hits) p.firstStatus=p.lastStatus;
    }
    if (!p.hits++) p.firstFrame=frame;
    p.lastFrame=frame;
    p.lastOrder=++order_;
}

class CpuEngine::Impl final : public Dynarmic::A32::UserCallbacks {
public:
    GuestMemory memory;
    GuestMemory::CodeToken cached_code;
    std::uint64_t code_fetches = 0, data_callbacks = 0;
    using Config = Dynarmic::A32::UserConfig;
    static_assert(kGuestPageSize == (1u << Config::PAGE_BITS));
    using PageTable = std::array<std::uint8_t*, Config::NUM_PAGE_TABLE_ENTRIES>;
    static_assert(kGuestLargeApplicationByteLimit/kGuestPageSize<=Config::NUM_PAGE_TABLE_ENTRIES);
    struct DataPages {
        PageTable loads,stores;
        // Reverse index for stable entries only. No index is read unless
        // loads[page] is populated and all mutable sources are detached.
        std::array<std::uint32_t,Config::NUM_PAGE_TABLE_ENTRIES> positions;
    };
    static_assert(offsetof(DataPages,stores)==Config::NUM_PAGE_TABLE_ENTRIES*sizeof(std::uint8_t*));
    std::unique_ptr<DataPages, decltype(&std::free)> data_pages{nullptr, &std::free};
    std::vector<std::uint32_t> cached_indices;
    // One slot per mapped guest page. Stable pages grow from the front,
    // mutable file mappings from the back, with no per-SVC allocation.
    std::size_t cached_count = 0, source_count = 0;
    std::shared_ptr<GuestThreadCp15> thread_registers=std::make_shared<GuestThreadCp15>();
    Dynarmic::ExclusiveMonitor exclusive_monitor{1};
    std::unique_ptr<ArmEabi> linux_abi;
    std::array<GuestSyscall,128> syscall_trace{};
    bool trace_syscalls=false;
    std::vector<GuestSyscall> unsupported_trace;
    std::vector<GuestFault> fault_trace;
    std::uint64_t remaining = 0;
    std::uint64_t slice_remaining = 0;
    std::uint64_t consumed = 0;
    std::string reason;
    std::uint32_t fault = 0;
    using CpuFault=ArmEabi::CpuFault;
    struct PendingFault {
        CpuFault detail;
        std::optional<std::uint32_t> instruction;
    };
    std::optional<PendingFault> pending_fault;
    std::uint32_t return_trap = kReturnTrap;
    GuestCallBridge* call_bridge = nullptr;
    GuestProcessBridge* process_bridge = nullptr;
    bool resumable=false;
    GuestCodeProfile* profile = nullptr;
    GuestBufferSource* buffer_source = nullptr;
    std::unique_ptr<Dynarmic::A32::Jit> jit;

    ExecutionCounters totals;
    std::uint64_t slice_start_jit_ns=0;
    std::chrono::steady_clock::time_point translation_start;
    void A32TranslationBegin() noexcept override {
        translation_start=std::chrono::steady_clock::now();
    }
    void A32TranslationEnd(std::size_t bytes) noexcept override {
        const auto elapsed=std::chrono::steady_clock::now()-translation_start;
        totals.translation_ns+=std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count();
        ++totals.blocks;
        totals.generated_bytes+=bytes;
        // Let the dispatcher return at a safe block boundary. Do not
        // subtract compilation time from the architectural tick budget.
        if (linux_abi && linux_abi->translationSliceExpired(
                std::chrono::nanoseconds{totals.translation_ns-slice_start_jit_ns}))
            jit->HaltExecution(kScheduleThread);
    }
    void A32CacheCleared() noexcept override { ++totals.cache_clears; }
    ExecutionCounters counters() const noexcept {
        auto c=totals;
        c.ticks+=consumed;
        c.code_fetches+=code_fetches;
        c.data_callbacks+=data_callbacks;
        if (linux_abi) c.syscalls=linux_abi->syscall_count;
        return c;
    }
    explicit Impl(ExecutionMode mode,unsigned cacheMiB) {
        if (cacheMiB<16 || cacheMiB>128) throw std::invalid_argument("Invalid code cache size");
        Dynarmic::A32::UserConfig config;
        config.callbacks = this;
        config.arch_version = Dynarmic::A32::ArchVersion::v8;
        config.coprocessors[15] = thread_registers;
        config.global_monitor = &exclusive_monitor;
        config.optimizations = Dynarmic::no_optimizations;
        config.unsafe_optimizations = false;
        config.code_cache_size = cacheMiB * 1024 * 1024;
        config.check_halt_on_memory_access = true;
        config.always_little_endian = true;
        config.enable_cycle_counting = true;
        if (mode == ExecutionMode::Optimized) {
            // This build treats observable exits and faulting accesses as
            // barriers in the A32 register and flag passes. Unused memory
            // reads survive elimination, including accesses to unmapped data.
            config.optimizations = Dynarmic::OptimizationFlag::BlockLinking |
                                   Dynarmic::OptimizationFlag::GetSetElimination |
                                   Dynarmic::OptimizationFlag::ConstProp;
#if defined(__aarch64__)
            // The ARM64 dispatcher checks halt and tick limits before lookup.
            config.optimizations |= Dynarmic::OptimizationFlag::FastDispatch;
#endif
            // calloc lets the OS back unused entries with zero pages. A failed
            // allocation leaves Dynarmic on its fully checked callback path.
            data_pages.reset(static_cast<DataPages*>(std::calloc(1, sizeof(DataPages))));
            if (data_pages) {
                config.page_table=&data_pages->loads;
                config.split_page_table=true;
            }
            config.detect_misaligned_access_via_page_table = 16 | 32 | 64 | 128;
            config.only_detect_misalignment_via_page_table_on_page_boundary = true;
        }
        jit = std::make_unique<Dynarmic::A32::Jit>(config);
    }

    void clearPage(std::uint32_t index) noexcept {
        data_pages->loads[index]=nullptr;
        data_pages->stores[index]=nullptr;
    }

    // A syscall can truncate a mapped file or replace a shared backing page
    // even when the guest virtual address space stays unchanged.
    void clearSourcePages() noexcept {
        while (source_count) clearPage(cached_indices[cached_indices.size()-source_count--]);
    }

    void clearDataPages() noexcept {
        clearSourcePages();
        while (cached_count) clearPage(cached_indices[--cached_count]);
        memory.data_changes_.clear();
    }

    // Source-backed pages were detached before entering the host. A small
    // unmap or protection change should not evict the entire working set.
    void synchronizeData() noexcept {
        if (!memory.data_changes_.after) return;
        const auto changes=memory.data_changes_;
        memory.data_changes_.clear();
        if (!cached_count) return;
        if (changes.after-changes.first>cached_count) {
            // Widely separated changes, e.g. mremap across address regions.
            // Bound the cost by the number of populated pages.
            clearDataPages();
            return;
        }
        for (auto index=changes.first;index<changes.after;++index) {
            if (!data_pages->loads[index]) continue;
            const auto slot=data_pages->positions[index];
            const auto last=cached_indices[--cached_count];
            cached_indices[slot]=last;
            data_pages->positions[last]=slot;
            clearPage(index);
        }
    }

    template<bool Store>
    std::uint8_t* dataPointer(std::uint32_t address, std::size_t size) noexcept {
        ++data_callbacks;
        const auto offset = address % kGuestPageSize;
        if (!data_pages || size > kGuestPageSize - offset) return nullptr;
        const auto index = address / kGuestPageSize;
        if (!data_pages->loads[index]) {
            // A callback may replace a probe image with a larger application.
            // Fall back to checked access if this run's initial cache is full.
            if (cached_count+source_count>=cached_indices.size()) return nullptr;
            const auto page=memory.borrowPage(address-offset);
            if (!page.data) return nullptr;
            data_pages->loads[index]=page.data;
            if (page.writable) data_pages->stores[index]=page.data;
            if (page.mutable_source) cached_indices[cached_indices.size()-++source_count] = index;
            else {
                data_pages->positions[index]=static_cast<std::uint32_t>(cached_count);
                cached_indices[cached_count++] = index;
            }
        }
        auto* page=Store?data_pages->stores[index]:data_pages->loads[index];
        return page?page+offset:nullptr;
    }

    void stop(const char* why, std::uint32_t address = 0,
              Dynarmic::HaltReason extra = {}) {
        if (reason.empty()) { reason = why; fault = address; }
        jit->HaltExecution(Dynarmic::HaltReason::UserDefined1|extra);
    }
    static CpuFault memoryFault(GuestMemory::Fault error,bool write) {
        const auto kind=error.kind==GuestMemory::Fault::Unmapped?CpuFault::Unmapped:
                        error.kind==GuestMemory::Fault::Protection?CpuFault::Protection:CpuFault::Backing;
        return {kind,error.address,write};
    }
    void stopMemoryAccess(std::uint32_t address,CpuFault error) {
        if (linux_abi && reason.empty()) pending_fault=PendingFault{error,std::nullopt};
        const char* fallback=error.write?"memory_write_fault":"memory_read_fault";
        stop(linux_abi && error.kind==CpuFault::Backing?"memory_bus_fault":fallback,
             linux_abi?error.address:address,Dynarmic::HaltReason::MemoryAbort);
    }
    void synchronizeCode(GuestMemory* previous=nullptr) {
        try {
            const bool reuse=previous && data_pages && previous->matchesCode(cached_code);
            const auto changes=memory.synchronizeCode(cached_code);
            if (changes.reset && reuse) {
                for (const auto& range:memory.executableDifferences(*previous)) {
                    if (range.reset) jit->ClearCache();
                    else jit->InvalidateCacheRange(range.address,range.length);
                }
            } else if (changes.reset) jit->ClearCache();
            else if (changes.length) jit->InvalidateCacheRange(changes.address, changes.length);
        } catch (...) {
            cached_code.reset();
            throw;
        }
    }
    template<class T> T read(std::uint32_t address) {
        static_assert(std::endian::native == std::endian::little);
        if (const auto* data = dataPointer<false>(address, sizeof(T))) {
            T value;
            std::memcpy(&value, data, sizeof(value));
            return value;
        }
        std::array<std::uint8_t,sizeof(T)> bytes{};
        GuestMemory::Fault error;
        if (!memory.read(address,bytes,Read,&error)) {
            stopMemoryAccess(address,memoryFault(error,false));
            return 0;
        }
        return std::bit_cast<T>(bytes);
    }
    template<class T> void write(std::uint32_t address, T value) {
        if (auto* data = dataPointer<true>(address, sizeof(T))) {
            std::memcpy(data, &value, sizeof(value));
            return;
        }
        const auto bytes = std::bit_cast<std::array<std::uint8_t, sizeof(T)>>(value);
        GuestMemory::Fault error;
        if (!memory.write(address,bytes,&error))
            stopMemoryAccess(address,memoryFault(error,true));
    }
    template<class T> bool writeExclusive(std::uint32_t address,T value,T expected) {
        if (address%sizeof(T)) {
            stopMemoryAccess(address,{CpuFault::Alignment,address,true});
            return false;
        }
        GuestMemory::Fault error;
        if (!memory.access(address,sizeof(T),Read|Write,&error)) {
            stopMemoryAccess(address,memoryFault(error,true));
            return false;
        }
        if (read<T>(address)!=expected) return false;
        write(address,value);
        return true;
    }
    std::uint32_t MaxBlockInstructions() const override { return kMaxBlockInstructions; }
    const std::uint8_t* ReadRestorableCodePage(std::uint32_t address) const override {
        static_assert(kGuestPageSize==4096);
        if (!linux_abi || !data_pages || !ArmEabi::isDynamicPage(address,memory.byteLimit())) return nullptr;
        return memory.executablePage(address);
    }
    static void countVisit(std::uint64_t executor,std::uint64_t index) noexcept {
        auto& env=*reinterpret_cast<Impl*>(static_cast<std::uintptr_t>(executor));
        if (env.profile) env.profile->visit(index,env.process_bridge->presentedFrames());
    }
    static void countStatus(std::uint64_t executor,std::uint64_t index,std::uint64_t status) noexcept {
        auto& env=*reinterpret_cast<Impl*>(static_cast<std::uintptr_t>(executor));
        if (env.profile) env.profile->visit(index,env.process_bridge->presentedFrames(),static_cast<std::uint32_t>(status));
    }
    static void bindBuffer(std::uint64_t executor,std::uint64_t slot,std::uint64_t view) noexcept {
        auto& env=*reinterpret_cast<Impl*>(static_cast<std::uintptr_t>(executor));
        if (env.buffer_source && env.linux_abi)
            env.buffer_source->bind(env.linux_abi->threadId(),static_cast<std::uint32_t>(slot),
                                    static_cast<std::uint32_t>(view),static_cast<std::uint32_t>(view>>32));
    }
    void PreCodeTranslationHook(bool thumb,std::uint32_t pc,Dynarmic::A32::IREmitter& ir) override {
        if (!profile && !buffer_source) return;
        const auto page=pc&~(kGuestPageSize-1);
        const auto region=memory.nextMapping(page,std::uint64_t{page}+kGuestPageSize);
        if (!region || !(region->permissions&Execute) || !region->label) return;
        const auto offset=region->offset+(pc-page);
        if (buffer_source && (offset|std::uint64_t{thumb})==buffer_source->offset &&
            region->label->name==buffer_source->image)
            emitBufferBind(ir,bindBuffer,reinterpret_cast<std::uintptr_t>(this));
        if (!profile) return;
        const auto index=profile->index(region->label->name,offset,thumb);
        // Count at run time, including repetitions through a linked JIT
        // block. Neither the guest instructions nor its tick cost change.
        if (index>=GuestCodeProfile::capacity) return;
        if (profile->points()[index].observeStatus)
            emitProfileStatus(ir,countStatus,reinterpret_cast<std::uintptr_t>(this),index);
        else
            emitProfileVisit(ir,countVisit,reinterpret_cast<std::uintptr_t>(this),index);
    }
    std::optional<std::uint32_t> MemoryReadCode(std::uint32_t address) override {
        ++code_fetches;
        std::array<std::uint8_t,4> bytes{};
        if (!memory.read(address,bytes,Read|Execute)) {
            // Linux ARM __kuser_memory_barrier is called with BLX from
            // older EABI objects. Translate its actual A32 instructions,
            // without mapping a writable vector page or skipping the fence.
            if (linux_abi && (address==0xffff0fa0 || address==0xffff0fa4) &&
                !memory.access(address,4,0)) {
                return address==0xffff0fa0 ? 0xf57ff05bu  // dmb ish
                                           : 0xe12fff1eu; // bx lr
            }
            return std::nullopt;
        }
        return std::uint32_t{bytes[0]} | (std::uint32_t{bytes[1]}<<8)
            | (std::uint32_t{bytes[2]}<<16) | (std::uint32_t{bytes[3]}<<24);
    }
    std::uint8_t MemoryRead8(std::uint32_t a) override { return read<std::uint8_t>(a); }
    std::uint16_t MemoryRead16(std::uint32_t a) override { return read<std::uint16_t>(a); }
    std::uint32_t MemoryRead32(std::uint32_t a) override { return read<std::uint32_t>(a); }
    std::uint64_t MemoryRead64(std::uint32_t a) override { return read<std::uint64_t>(a); }
    void MemoryWrite8(std::uint32_t a, std::uint8_t v) override { write(a, v); }
    void MemoryWrite16(std::uint32_t a, std::uint16_t v) override { write(a, v); }
    void MemoryWrite32(std::uint32_t a, std::uint32_t v) override { write(a, v); }
    void MemoryWrite64(std::uint32_t a, std::uint64_t v) override { write(a, v); }
    bool MemoryWriteExclusive8(std::uint32_t a,std::uint8_t v,std::uint8_t expected) override { return writeExclusive(a,v,expected); }
    bool MemoryWriteExclusive16(std::uint32_t a,std::uint16_t v,std::uint16_t expected) override { return writeExclusive(a,v,expected); }
    bool MemoryWriteExclusive32(std::uint32_t a,std::uint32_t v,std::uint32_t expected) override { return writeExclusive(a,v,expected); }
    bool MemoryWriteExclusive64(std::uint32_t a,std::uint64_t v,std::uint64_t expected) override { return writeExclusive(a,v,expected); }
    void InterpreterFallback(std::uint32_t pc, std::size_t) override {
        stop("unsupported_instruction", pc);
    }
    bool deferPresentation() {
        auto& pacer=process_bridge->framePacer;
        return pacer.pending() && linux_abi->deferPresentation(pacer.take());
    }
    void CallSVC(std::uint32_t immediate) override {
        if (linux_abi) {
            if (immediate!=0) {
                if (!process_bridge) { stop("guest_svc_rejected",immediate); return; }
                clearSourcePages();
                try {
                    if (!process_bridge->dispatch(immediate,linux_abi->threadId(),jit->Regs(),memory))
                        stop("guest_bridge_rejected",immediate);
                    else if (resumable && process_bridge->yieldRequested())
                        stop("bridge_yield");
                    else if ((process_bridge->hostCompletion &&
                              linux_abi->deferHostCall(std::move(process_bridge->hostCompletion))) ||
                             deferPresentation())
                        jit->HaltExecution(kScheduleThread);
                    synchronizeData();
                    synchronizeCode();
                } catch (...) { clearDataPages();stop("host_bridge_exception",immediate); }
                return;
            }
            auto& regs=jit->Regs();
            if (trace_syscalls) {
                auto& event=syscall_trace[linux_abi->syscall_count%syscall_trace.size()];
                event.number=regs[7];event.pc=regs[15]-((jit->Cpsr()&0x20)?2:4);
                event.tid=linux_abi->threadId();
                event.result=0;event.completed=false;
                std::copy_n(regs.begin(),event.arguments.size(),event.arguments.begin());
            }
            clearSourcePages();
            try {
                linux_abi->dispatch(regs);
                synchronizeData();
                synchronizeCode();
            }
            catch (...) { clearDataPages();stop("host_syscall_exception",regs[7]);return; }
            if (trace_syscalls) {
                auto& event=syscall_trace[(linux_abi->syscall_count-1)%syscall_trace.size()];
                event.result=regs[0];
                event.completed=!linux_abi->currentThreadWaiting();
                if (event.completed && event.result==static_cast<std::uint32_t>(-ENOSYS) &&
                    unsupported_trace.size()<32) unsupported_trace.push_back(event);
                if (process_bridge) {
                    try { process_bridge->observeSyscall(event,memory); }
                    catch (...) { stop("host_trace_exception",event.number);return; }
                }
            }
            if (process_bridge && linux_abi->currentThreadExited()) {
                try { process_bridge->threadExited(linux_abi->threadId()); }
                catch (...) { stop("host_bridge_exception",regs[7]);return; }
            }
            if (linux_abi->exit_status>=0) stop("guest_exit");
            else if (linux_abi->requestsSwitch()) jit->HaltExecution(kScheduleThread);
            return;
        }
        // A host callback may replace the entire memory image.
        clearDataPages();
        // This private sentinel is placed at LR by the harness, not a syscall.
        if (immediate == 0xa32 && jit->Regs()[15] == return_trap + 4)
            stop("returned");
        else if (call_bridge) {
            // Never unwind a C++ exception through generated JIT frames.
            try {
                if (!call_bridge->dispatch(immediate,jit->Regs(),memory)) stop("guest_bridge_rejected",immediate);
                synchronizeCode();
            } catch (...) { stop("host_bridge_exception",immediate); }
        }
        else stop("guest_svc_rejected", immediate);
    }
    void ExceptionRaised(std::uint32_t pc, Dynarmic::A32::Exception exception) override {
        if (!reason.empty()) return;
        switch (exception) {
        case Dynarmic::A32::Exception::UndefinedInstruction:
            if (linux_abi) pending_fault=PendingFault{{CpuFault::Undefined,pc},pc};
            stop("undefined_instruction",pc);
            break;
        case Dynarmic::A32::Exception::Breakpoint:
            if (linux_abi) pending_fault=PendingFault{{CpuFault::Breakpoint,pc},pc};
            stop("guest_exception",pc);
            break;
        case Dynarmic::A32::Exception::NoExecuteFault: {
            // A Thumb-2 instruction can straddle two pages. The saved PC
            // points at the first halfword even if the second one faulted.
            GuestMemory::Fault error;
            if (linux_abi && !memory.access(pc,4,Read|Execute,&error)) {
                pending_fault=PendingFault{memoryFault(error,false),pc};
                stop(error.kind==GuestMemory::Fault::Backing?"memory_bus_fault":"no_execute_fault",error.address);
            } else stop("no_execute_fault",pc);
            break;
        }
        default: stop("guest_exception", pc); break;
        }
    }
    void AddTicks(std::uint64_t ticks) override {
        consumed += ticks;
        remaining = ticks >= remaining ? 0 : remaining - ticks;
        slice_remaining = ticks >= slice_remaining ? 0 : slice_remaining - ticks;
    }
    std::uint64_t GetTicksRemaining() override { return slice_remaining; }

    GuestLocation location(std::uint32_t address) const {
        GuestLocation info;
        info.address=address;
        const auto page=address&~(kGuestPageSize-1);
        const auto region=memory.nextMapping(page,std::uint64_t{page}+kGuestPageSize);
        if (region) {
            info.permissions=region->permissions;
            if (region->label) {
                info.image=region->label->name;
                info.offset=region->offset+(address-page);
            }
        }
        return info;
    }

    GuestLocation svcSite(const GuestState& state,std::uint32_t immediate) const {
        const auto pc=state.registers[15];
        const bool thumb=state.cpsr&0x20;
        const auto width=thumb?2u:4u;
        if (pc<width || pc%width) return {};
        // Do not infer a site from an unrelated PC, or from code that
        // the guest has since replaced. The page can be execute-only.
        std::uint32_t instruction=0;
        if (!memory.read(pc-width,{reinterpret_cast<std::uint8_t*>(&instruction),width},Execute))
            return {};
        if (thumb) {
            if (immediate>0xff || instruction!=(0xdf00u|immediate)) return {};
        } else if (immediate>0xffffff || (instruction>>28)==15u ||
                   (instruction&0x0fffffffu)!=(0x0f000000u|immediate)) return {};
        return location(pc-width);
    }

    bool resumeGuest() {
        ++totals.schedules;
        ArmEabi::ThreadContext outgoing{jit->Regs(),jit->ExtRegs(),jit->Cpsr(),jit->Fpscr(),
                                        thread_registers->read_only,thread_registers->user};
        // A memory abort saves the precise PC in the JIT epilogue. For an
        // explicit exception Dynarmic has already advanced to the next PC.
        if (pending_fault && pending_fault->instruction) outgoing.registers[15]=*pending_fault->instruction;
        if (pending_fault && trace_syscalls && fault_trace.size()<8) {
            fault_trace.push_back({linux_abi->threadId(),linux_abi->syscall_count,reason,
                                   location(outgoing.registers[15]),location(outgoing.registers[14]&~1u),
                                   location(pending_fault->detail.address),pending_fault->detail.write});
        }
        if (process_bridge && linux_abi->currentThreadWaiting())
            linux_abi->observePresentation(process_bridge->presentedFrames());
        const auto outcome=pending_fault?linux_abi->deliverFault(outgoing,pending_fault->detail):
                                         linux_abi->schedule(outgoing);
        switch (outcome) {
        case ArmEabi::ScheduleResult::Resumed: break;
        case ArmEabi::ScheduleResult::Deadlock: reason="guest_thread_deadlock";return false;
        case ArmEabi::ScheduleResult::IdleTimeout: reason="guest_thread_idle_timeout";return false;
        case ArmEabi::ScheduleResult::SignalTerminated:
            if (!pending_fault) reason="guest_signal";
            return false;
        case ArmEabi::ScheduleResult::SignalFrameFault:
            reason="guest_signal_frame_fault";
            fault=linux_abi->signal_fault_address;
            return false;
        }
        const auto& current=linux_abi->context();
        if (pending_fault) {
            pending_fault.reset();
            reason.clear();
            fault=0;
            jit->ClearHalt(Dynarmic::HaltReason::UserDefined1|Dynarmic::HaltReason::MemoryAbort);
        }
        jit->ClearHalt(kScheduleThread);
        jit->ClearExclusiveState();
        exclusive_monitor.Clear();
        jit->Regs()=current.registers;
        jit->ExtRegs()=current.vector_registers;
        jit->SetCpsr(current.cpsr);
        jit->SetFpscr(current.fpscr);
        thread_registers->read_only=current.thread_pointer;
        thread_registers->user=current.user_thread_pointer;
        const auto wait=linux_abi->takeWaitResult();
        if (trace_syscalls && wait && linux_abi->syscall_count-wait->index<=syscall_trace.size()) {
            auto& event=syscall_trace[wait->index%syscall_trace.size()];
            event.result=wait->value;
            event.completed=true;
        }
        return true;
    }

    GuestState prepareElf(LoadedElf& image,std::span<const GuestFile> files,bool trace,GuestProcessBridge* bridge) {
        GuestState initial;
        initial.registers[15]=image.entry&~1u;
        initial.registers[13]=image.stack_pointer;
        initial.cpsr=(image.entry&1)?0x30:0x10;
        call_bridge=nullptr;
        trace_syscalls=trace;
        memory=std::move(image.memory);
        linux_abi=std::make_unique<ArmEabi>(memory,image.initial_break,thread_registers->read_only,
                                           files,image.executable_path,image.command_line);
        process_bridge=bridge;
        if (bridge && bridge->allowUdp() && memory.isApplication())
            linux_abi->enableUdp();
        profile=bridge?bridge->codeProfile():nullptr;
        buffer_source=bridge?bridge->bufferSource():nullptr;
        if (buffer_source) buffer_source->pending={};
        return initial;
    }
    CpuResult execute(const GuestState& initial, std::uint64_t tick_budget,GuestMemory* previous=nullptr,
                      bool continuing=false,GuestTickObserver* observer=nullptr) {
        std::uint64_t sampleAt=GuestTickObserver::interval;
        const bool application=linux_abi && memory.isApplication();
        const auto limit=application && process_bridge?process_bridge->timeLimitSeconds():
                                                       GuestProcessBridge::defaultSeconds;
        if (!limit || limit>GuestProcessBridge::maxSeconds)
            throw std::invalid_argument("Invalid guest time limit");
        const auto elf_limit=application?GuestProcessBridge::applicationBudget(limit):4000000u;
        const std::chrono::seconds wall_limit{limit};
        const auto start=std::chrono::steady_clock::now();
        unsupported_trace.clear();
        fault_trace.clear();
        if (!tick_budget || tick_budget>(linux_abi?elf_limit:100000u)) throw std::invalid_argument("Invalid execution budget");
        if (data_pages && cached_indices.size()<memory.byteLimit()/kGuestPageSize)
            cached_indices.resize(memory.byteLimit()/kGuestPageSize);
        // No borrowed pointers survive execute(). Discard changes made by
        // the loader before the first page of this execution can be cached.
        memory.data_changes_.clear();
        if (!continuing) jit->Reset();
        else jit->ClearExclusiveState();
        // Queue cache invalidation after Reset; ARM64 halt flags live separately.
        jit->ClearHalt(Dynarmic::HaltReason::UserDefined1|Dynarmic::HaltReason::MemoryAbort|kScheduleThread);
        synchronizeCode(previous);
        if (previous) *previous=GuestMemory{};
        exclusive_monitor.Clear();
        if (continuing) totals=counters();
        else totals={};
        remaining=tick_budget; consumed=0; code_fetches=0; data_callbacks=0; reason.clear(); fault=0;
        pending_fault.reset();
        if (!continuing) {
            thread_registers->read_only=0;
            thread_registers->user=0;
            jit->Regs()=initial.registers; jit->SetCpsr(initial.cpsr); jit->SetFpscr(0);
        }
        // Every thread scheduled here shares this GuestMemory (CLONE_VM).
        // Never carry borrowed pointers into a different image or resume.
        struct PageScope {
            Impl& owner;
            ~PageScope() { owner.clearDataPages(); }
        } pages{*this};
        // On a checkpoint the presenter yielded before parking. Use the
        // original absolute deadline, including time spent outside the JIT.
        if (continuing && deferPresentation()) resumeGuest();
        while (remaining && reason.empty()) {
            slice_remaining=linux_abi && linux_abi->needsQuantum()?std::min(remaining,linux_abi->threadQuantum()):remaining;
            if (application) {
                if (process_bridge && process_bridge->complete()) { reason="bridge_complete"; break; }
                if (std::chrono::steady_clock::now()-start>=wall_limit) {
                    reason="wall_time_limit"; break;
                }
                slice_remaining=std::min<std::uint64_t>(slice_remaining,262144);
            }
            Dynarmic::HaltReason halt;
            try {
                slice_start_jit_ns=totals.translation_ns;
                halt = jit->Run();
                if (observer && consumed>=sampleAt) {
                    observer->observe(linux_abi->threadId(),location(jit->Regs()[15]),location(jit->Regs()[14]&~1u));
                    sampleAt=(consumed/GuestTickObserver::interval+1)*GuestTickObserver::interval;
                }
                // A quantum check with no eligible peer cannot change guest
                // mappings. Faults and explicit requests take the full path.
                if (linux_abi && !slice_remaining && remaining && halt==Dynarmic::HaltReason{} &&
                    reason.empty() && !pending_fault && linux_abi->continueAfterQuantum()) {
                    // Match the scheduler boundary when peers exist. A timer
                    // check in a single-thread process keeps the monitor.
                    if (linux_abi->hasPeer()) {
                        jit->ClearExclusiveState();
                        exclusive_monitor.Clear();
                    }
                    continue;
                }
            } catch (...) {
                clearDataPages();
                cached_code.reset();
                throw;
            }
            if (!remaining || (!reason.empty() && !pending_fault)) break;
            if (linux_abi && (pending_fault || !slice_remaining || Dynarmic::Has(halt,kScheduleThread))) {
                // Completing a blocked operation may modify file backing,
                // independently of changes to the mapping. Only stable
                // map nodes survive this boundary. SVCs use the same check.
                clearSourcePages();
                if (!resumeGuest()) break;
                synchronizeData();
            } else if (!Dynarmic::Has(halt,Dynarmic::HaltReason::CacheInvalidation)) break;
        }
        if (reason.empty()) reason=remaining==0?"budget_exhausted":"unexpected_halt";
        CpuResult result;
        result.state={jit->Regs(),jit->Cpsr()}; result.fpscr=jit->Fpscr(); result.stop_reason=reason;
        result.ticks=consumed; result.code_fetches=code_fetches; result.fault_address=fault;
        result.data_callbacks=data_callbacks;
        result.peak_bytes=memory.peakMappedBytes();
        result.runtime_ms=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-start).count();
        result.unsupported_trace=std::move(unsupported_trace);
        if (linux_abi && trace_syscalls) {
            const auto pc=location(result.state.registers[15]);
            result.pc_image=pc.image;
            result.pc_offset=pc.offset;
            if (reason!="bridge_yield" && reason!="bridge_complete") {
                result.stop_tid=linux_abi->threadId();
                result.caller=location(result.state.registers[14]&~1u);
                if (reason=="guest_bridge_rejected" || reason=="host_bridge_exception" || reason=="guest_svc_rejected")
                    result.svc_site=svcSite(result.state,fault);
            }
            result.fault_trace=std::move(fault_trace);
        }
        for (std::uint32_t page=kCodeBase; page<kMemoryEnd; page+=kGuestPageSize)
            memory.read(page,std::span{result.memory}.subspan(page,kGuestPageSize));
        if (linux_abi) {
            result.exit_status=linux_abi->exit_status;
            result.stdout_text=linux_abi->stdout_text; result.stderr_text=linux_abi->stderr_text;
            result.created_directories=linux_abi->created_directories;
            result.syscall_count=linux_abi->syscall_count; result.unsupported_syscalls=linux_abi->unsupported;
            result.threads_created=linux_abi->threads_created; result.peak_guest_threads=linux_abi->peak_threads;
            result.terminating_signal=linux_abi->terminating_signal;
            result.signals_delivered=linux_abi->signals_delivered;
            if (trace_syscalls) {
                const auto count=std::min<std::uint64_t>(syscall_trace.size(),result.syscall_count);
                for (auto index=result.syscall_count-count;index<result.syscall_count;++index)
                    result.syscall_trace.push_back(syscall_trace[index%syscall_trace.size()]);
            }
        }
        return result;
    }
};

CpuEngine::CpuEngine(ExecutionMode mode,unsigned cacheMiB) : impl_(std::make_unique<Impl>(mode,cacheMiB)) {}
ExecutionCounters CpuEngine::counters() const noexcept { return impl_->counters(); }
ExecutionCounters ElfSession::counters() const noexcept { return impl_->counters(); }
CpuEngine::~CpuEngine() = default;

ElfSession::ElfSession(LoadedElf image,std::vector<GuestFile> files,GuestProcessBridge& bridge,
                       bool trace,CpuEngine::ExecutionMode mode,unsigned cacheMiB)
    :image_(std::move(image)),files_(std::move(files)),impl_(std::make_unique<CpuEngine::Impl>(mode,cacheMiB)) {
    initialFiles_=files_.size();
    // ArmEabi and its FDs keep views into these strings and byte buffers.
    files_.reserve(initialFiles_+resourceLimit);
    impl_->resumable=true;
    initial_=impl_->prepareElf(image_,files_,trace,&bridge);
}
ElfSession::~ElfSession() = default;
void ElfSession::attachFiles(std::vector<GuestFile> resources) {
    if (state_!=State::Suspended) throw std::logic_error("ELF session is not suspended");
    const auto old=files_.size();
    if (resources.size()>resourceLimit-(old-initialFiles_))
        throw std::invalid_argument("Too many guest resources");
    for (auto& file:resources) files_.push_back(std::move(file));
    try { impl_->linux_abi->extendFiles(files_); }
    catch (...) { files_.resize(old); throw; }
}
CpuResult ElfSession::resume(std::uint64_t tick_budget) {
    if (state_!=State::New && state_!=State::Suspended)
        throw std::logic_error("ELF session is busy or finished");
    const bool continuing=state_==State::Suspended;
    state_=State::Busy;
    try {
        auto result=impl_->execute(initial_,tick_budget,nullptr,continuing);
        state_=result.stop_reason=="bridge_yield"?State::Suspended:State::Finished;
        return result;
    } catch (...) { state_=State::Finished; throw; }
}

namespace {
void executeHooks(CpuEngine& engine,LoadedSharedObject& image,std::span<const std::uint32_t> entries,
                  SharedObjectState completed) {
    try {
        for (const auto entry:entries) {
            const auto result=engine.call(image.memory,entry,image.stack_pointer,{},10000);
            if (result.stop_reason!="returned" || result.state.registers[13]!=image.stack_pointer ||
                result.state.registers[15]!=kFunctionReturnTrap+4)
                throw std::runtime_error("so_lifecycle_call_failed: "+result.stop_reason);
        }
        image.state=completed;
    } catch (...) {
        image.state=SharedObjectState::Failed;
        throw;
    }
}
}

void CpuEngine::initializeSharedObject(LoadedSharedObject& image) {
    if (image.state==SharedObjectState::Ready) return;
    if (image.state!=SharedObjectState::Linked) throw std::invalid_argument("so_lifecycle_not_linked");
    image.state=SharedObjectState::Initializing;
    executeHooks(*this,image,image.initializers,SharedObjectState::Ready);
}

void CpuEngine::finalizeSharedObject(LoadedSharedObject& image) {
    if (image.state==SharedObjectState::Closed) return;
    if (image.state!=SharedObjectState::Ready) throw std::invalid_argument("so_lifecycle_not_ready");
    image.state=SharedObjectState::Finalizing;
    executeHooks(*this,image,image.finalizers,SharedObjectState::Closed);
}

CpuResult CpuEngine::run(std::span<const std::uint8_t> code, const GuestState& initial,
                         std::uint64_t tick_budget) {
    if (code.empty() || code.size() > kReturnTrap - kCodeBase || !tick_budget || tick_budget > 100000)
        throw std::invalid_argument("Invalid code size or execution budget");
    if (initial.registers[15] != kCodeBase || (initial.cpsr & ~0x20u) != 0x10)
        throw std::invalid_argument("Harness requires user-mode ARM/Thumb entry at code base");
    auto& env = *impl_;
    env.linux_abi.reset();
    env.call_bridge=nullptr;
    env.return_trap=kReturnTrap;
    env.memory=GuestMemory{};
    env.memory.map(kCodeBase,kGuestPageSize,Read|Execute);
    env.memory.map(kDataBase,kMemoryEnd-kDataBase,Read|Write);
    env.memory.initialize(kCodeBase,code);
    // ARM SVC #0xa32; LR always points to this ARM return sentinel.
    env.memory.initialize(kReturnTrap,kReturnInstruction);
    return env.execute(initial,tick_budget);
}

CpuResult CpuEngine::runElf(LoadedElf image, std::uint64_t tick_budget, std::span<const GuestFile> files,bool trace_syscalls,
                            GuestProcessBridge* bridge,GuestTickObserver* observer) {
    auto& env=*impl_;
    auto previous=std::move(env.memory);
    const auto initial=env.prepareElf(image,files,trace_syscalls,bridge);
    // The same executable pages can be used by a later unprofiled launch.
    // Invalidate in both directions, including on exceptions.
    if (env.profile || env.buffer_source) env.cached_code.reset();
    const auto clear=[&] {
        if (env.profile || env.buffer_source) env.cached_code.reset();
        env.buffer_source=nullptr;
        env.profile=nullptr;
        env.process_bridge=nullptr;
        env.totals.syscalls=env.linux_abi->syscall_count;
        env.linux_abi.reset();
    };
    try {
        auto result=env.execute(initial,tick_budget,&previous,false,observer);
        clear();
        return result;
    } catch (...) { clear();throw; }
}

CpuResult CpuEngine::call(GuestMemory& memory,std::uint32_t entry,std::uint32_t stack_pointer,
                         std::span<const std::uint32_t> arguments,std::uint64_t tick_budget,GuestCallBridge* bridge) {
    const auto stack_bytes=arguments.size()>4?(arguments.size()-4)*4:0;
    if (arguments.size()>kMaxCallWords || (!(entry&1) && entry%4) || stack_pointer%8 || stack_pointer<16
        || !memory.access(entry&~1u,(entry&1)?2:4,Read|Execute)
        || !memory.access(stack_pointer-16,16,Read|Write)
        || (stack_bytes && !memory.access(stack_pointer,stack_bytes,Read|Write))
        || !tick_budget || tick_budget>100000)
        throw std::invalid_argument("Invalid guest function call");
    if (!memory.access(kFunctionReturnTrap,kGuestPageSize,0)) {
        memory.map(kFunctionReturnTrap,kGuestPageSize,Read|Execute);
        memory.initialize(kFunctionReturnTrap,kReturnInstruction);
    } else {
        std::array<std::uint8_t,4> instruction{};
        if (!memory.read(kFunctionReturnTrap,instruction,Read|Execute) || instruction!=kReturnInstruction)
            throw std::invalid_argument("Guest return trap mapping conflicts with the image");
    }
    GuestState initial;
    std::copy_n(arguments.begin(),std::min<std::size_t>(4,arguments.size()),initial.registers.begin());
    if(stack_bytes){
        std::array<std::uint8_t,(kMaxCallWords-4)*4> bytes{};
        for(std::size_t i=4;i<arguments.size();++i)for(unsigned j=0;j<4;++j)
            bytes[(i-4)*4+j]=static_cast<std::uint8_t>(arguments[i]>>(j*8));
        if(!memory.write(stack_pointer,std::span{bytes}.first(stack_bytes)))
            throw std::invalid_argument("Guest argument stack write failed");
    }
    initial.registers[13]=stack_pointer;initial.registers[14]=kFunctionReturnTrap;
    initial.registers[15]=entry&~1u;initial.cpsr=(entry&1)?0x30:0x10;
    auto& env=*impl_;env.linux_abi.reset();env.return_trap=kFunctionReturnTrap;
    env.call_bridge=bridge;
    env.memory=std::move(memory);
    const auto finish = [&]() noexcept {
        if (bridge) bridge->finishCall(env.memory);
        env.call_bridge=nullptr;
        memory=std::move(env.memory);
    };
    try {
        auto result=env.execute(initial,tick_budget);
        finish();
        return result;
    } catch (...) { finish();throw; }
}
}
