#include "arm_eabi.h"
#include "arm_signal.h"
#include "arm_wire.h"

#include <algorithm>
#include <bit>
#include <cerrno>
#include <ctime>
#include <fcntl.h>
#include <new>
#include <signal.h>
#include <unistd.h>

namespace a32bridge {
namespace {
using arm_wire::packWords;
using arm_wire::unpackWord;
using namespace arm_signal;

bool ignored(std::uint32_t handler,std::uint32_t signal) {
    return handler==kIgnore || (handler==kDefault &&
        (signal==SIGCHLD || signal==SIGURG || signal==SIGWINCH || signal==SIGCONT));
}

bool jobControlStop(std::uint32_t signal) {
    return signal==SIGSTOP || signal==SIGTSTP || signal==SIGTTIN || signal==SIGTTOU;
}

// signalfd uses a fixed 128-byte record on both ABIs. Convert the guest's
// LP32 siginfo fields explicitly and leave all unused record bytes zero.
std::array<std::uint8_t,128> signalRecord(const Info& info) {
    Info words{info[0],info[1],info[2]};
    const auto code=std::bit_cast<std::int32_t>(info[2]);
    if (code==SI_TIMER) {
        words[6]=info[3]; // ssi_tid
        words[8]=info[4]; // ssi_overrun
    } else if (code==SI_SIGIO) {
        words[7]=info[3]; // ssi_band
        words[5]=info[4]; // ssi_fd
    } else {
        words[3]=info[3]; // ssi_pid
        words[4]=info[4]; // ssi_uid
    }
    if (code<0 && code!=SI_TKILL && code!=SI_SIGIO) {
        words[11]=info[5]; // ssi_int
        words[12]=info[5]; // ssi_ptr, zero-extended from the guest pointer
    }
    return std::bit_cast<std::array<std::uint8_t,128>>(words);
}
}

std::uint32_t ArmEabi::signalAction(const std::array<std::uint32_t,16>& r) {
    const bool legacy=r[7]==67;
    const auto number=r[0];
    if (!number || number>signal_actions_.size() || (!legacy && r[3]!=8) ||
        (r[1] && (signalBit(number)&kUnmaskable))) return error(EINVAL);
    const auto size=legacy?16u:20u;
    auto& current=signal_actions_[number-1];
    std::array<std::uint8_t,20> bytes{};
    if ((r[1] && !memory_.read(r[1],std::span{bytes}.first(size))) ||
        (r[2] && !memory_.access(r[2],size,Write))) return error(EFAULT);
    const auto words=std::bit_cast<std::array<std::uint32_t,5>>(bytes);
    SignalAction replacement{};
    if (r[1]) {
        // ARM old_sigaction stores a 32-bit mask immediately after the handler.
        replacement.handler=words[0];
        replacement.flags=words[legacy?2:1];
        replacement.restorer=words[legacy?3:2];
        replacement.mask=(legacy?words[1]:(std::uint64_t{words[4]}<<32)|words[3])&~kUnmaskable;
        if (replacement.handler>kIgnore && !(replacement.flags&kRestorer) &&
            !prepareSignalReturnPage()) return error(ENOMEM);
    }
    if (r[2]) {
        const auto low=static_cast<std::uint32_t>(current.mask);
        const auto high=static_cast<std::uint32_t>(current.mask>>32);
        const auto saved=legacy?std::array{current.handler,low,current.flags,current.restorer,0u}:
                                std::array{current.handler,current.flags,current.restorer,low,high};
        const auto output=std::bit_cast<decltype(bytes)>(saved);
        if (!memory_.write(r[2],std::span{output}.first(size))) return error(EFAULT);
    }
    if (r[1]) {
        current=replacement;
        if (ignored(current.handler,number)) {
            process_pending_.discard(number);
            for (auto& thread:threads_) thread.pending.discard(number);
            if (!posix_timers_.empty()) discardNotifications(number);
        }
    }
    return 0;
}

std::uint32_t ArmEabi::signalMask(const std::array<std::uint32_t,16>& r) {
    const bool legacy=r[7]==126;
    if ((!legacy && r[3]!=8) || (r[1] && r[0]>2)) return error(EINVAL);
    const auto size=legacy?4u:8u;
    std::array<std::uint8_t,8> bytes{};
    if ((r[1] && !memory_.read(r[1],std::span{bytes}.first(size))) ||
        (r[2] && !memory_.access(r[2],size,Write))) return error(EFAULT);
    auto& thread=currentThread();
    const auto previous=thread.signal_mask;
    if (r[2]) {
        const auto old=packWords<8>(std::array{previous});
        if (!memory_.write(r[2],std::span{old}.first(size))) return error(EFAULT);
    }
    if (r[1]) {
        const auto mask=unpackWord(bytes)&~kUnmaskable;
        switch (r[0]) {
        case 0:thread.signal_mask|=mask;break;
        case 1:thread.signal_mask&=~mask;break;
        case 2:thread.signal_mask=mask|(legacy?previous&0xffffffff00000000ull:0);break;
        }
        if ((thread.pending.mask|process_pending_.mask)&~thread.signal_mask) switch_requested_=true;
    }
    return 0;
}

std::uint32_t ArmEabi::signalStack(const std::array<std::uint32_t,16>& r) {
    std::array<std::uint8_t,12> bytes{};
    if ((r[0] && !memory_.read(r[0],bytes)) || (r[1] && !memory_.access(r[1],bytes.size(),Write)))
        return error(EFAULT);
    auto& current=currentThread().signal_stack;
    auto previous=current;
    const bool active=onStack(current,r[13]) && !(current[1]&kAutoDisarm);
    if (active) previous[1]|=kStackActive;
    if (r[0]) {
        if (active) return error(EPERM);
        const auto next=std::bit_cast<Stack>(bytes);
        const auto flags=next[1]&~kAutoDisarm;
        if (flags!=0 && flags!=kStackActive && flags!=kStackDisabled) return error(EINVAL);
        if (flags==kStackDisabled) current={0,kStackDisabled,0};
        else {
            if (next[2]<2048) return error(ENOMEM);
            if (std::uint64_t{next[0]}+next[2]>(std::uint64_t{1}<<32)) return error(EINVAL);
            current={next[0],next[1]&kAutoDisarm,next[2]};
        }
    }
    if (r[1] && !memory_.write(r[1],std::bit_cast<decltype(bytes)>(previous))) return error(EFAULT);
    return 0;
}

std::uint32_t ArmEabi::SignalQueue::push(const Info& info,std::uint64_t sequence,bool timer) {
    const auto number=info[0];
    // POSIX timers each have their own notification, even when two timers
    // use the same standard signal. Ordinary standard signals coalesce.
    if (!timer && number<32 && (mask&signalBit(number))) return 0;
    constexpr std::size_t kRealtimeLimit=256;
    const auto standard=std::popcount(mask&0x7fffffffull);
    if ((timer || number>=32) && entries.size()-standard>=kRealtimeLimit) return error(EAGAIN);
    try { entries.push_back({info,sequence}); }
    catch (const std::bad_alloc&) { return error(EAGAIN); }
    mask|=signalBit(number);
    return 0;
}

bool ArmEabi::SignalQueue::recordOverrun(std::uint64_t sequence) {
    auto it=std::find_if(entries.begin(),entries.end(),[sequence](const Entry& entry) {
        return entry.sequence==sequence;
    });
    if (it==entries.end()) return false;
    if (it->info[4]<INT32_MAX) ++it->info[4];
    return true;
}

void ArmEabi::SignalQueue::discard(std::uint32_t number) {
    mask&=~signalBit(number);
    std::erase_if(entries,[number](const Entry& entry) {return entry.info[0]==number;});
}

std::uint64_t ArmEabi::SignalQueue::latest(std::uint64_t set) const {
    if (!(mask&set)) return 0;
    const auto it=std::find_if(entries.rbegin(),entries.rend(),[set](const Entry& entry) {
        return (set&signalBit(entry.info[0]))!=0;
    });
    return it==entries.rend()?0:it->sequence;
}

ArmEabi::SignalQueue::Entry ArmEabi::SignalQueue::take(std::uint32_t number) {
    const auto matches=[number](const Entry& entry) {return entry.info[0]==number;};
    const auto first=std::find_if(entries.begin(),entries.end(),matches);
    const auto entry=*first;
    const auto next=entries.erase(first);
    if (std::none_of(next,entries.end(),matches)) mask&=~signalBit(number);
    return entry;
}

std::optional<Info> ArmEabi::dequeueSignal(Thread& thread,std::uint64_t set) {
    auto& queue=(thread.pending.mask&set)?thread.pending:process_pending_;
    const auto ready=queue.mask&set;
    if (!ready) return std::nullopt;
    auto entry=queue.take(static_cast<std::uint32_t>(std::countr_zero(ready)+1));
    if (&queue==&process_pending_ && entry.info[0]==SIGALRM) resumeIntervalTimer();
    if (entry.info[2]==static_cast<std::uint32_t>(SI_TIMER)) consumeNotification(entry);
    return entry.info;
}

std::optional<std::uint32_t> ArmEabi::queueSignal(const std::array<std::uint32_t,16>& r) {
    const bool group=r[7]==178;
    if (!r[0] || r[0]>INT32_MAX || (!group && (!r[1] || r[1]>INT32_MAX))) return error(EINVAL);
    if (r[0]!=process_id_) return error(ESRCH);
    std::array<std::uint8_t,sizeof(Info)> bytes{};
    if (!memory_.read(r[group?2:3],bytes)) return error(EFAULT);
    auto info=std::bit_cast<Info>(bytes);
    info[0]=r[group?1:2];
    return sendSignal(group?0:r[1],info[0],group,&info);
}

std::optional<std::uint32_t> ArmEabi::sendSignal(std::uint32_t tid,std::uint32_t signal,bool process_wide,
                                                const Info* supplied,std::uint64_t* queued) {
    auto* target=process_wide?nullptr:findThread(tid);
    if (!process_wide && !target) return error(ESRCH);
    if (signal>64) return error(EINVAL);
    if (!signal) return 0;
    const auto bit=signalBit(signal);
    const auto handler=signal_actions_[signal-1].handler;
    if (handler==kDefault && jobControlStop(signal)) return std::nullopt;
    const auto accepts=[bit](const Thread& thread) {
        return thread.status!=ThreadStatus::Free && !(thread.signal_mask&bit);
    };
    const bool ready=target?accepts(*target):std::any_of(threads_.begin(),threads_.end(),accepts);
    if (ready && ignored(handler,signal)) return 0;
    auto& queue=target?target->pending:process_pending_;
    if (queued && *queued && queue.recordOverrun(*queued)) return 0;
    const auto result=queue.push(supplied?*supplied:signalInfo(signal,!process_wide,process_id_,::getuid()),
                                 ++signal_sequence_,queued!=nullptr);
    if (!result && queued) *queued=signal_sequence_;
    // A masked signal can wake a different thread in sigwait or signalfd.
    if (!result && (ready || live_threads_>1)) switch_requested_=true;
    return result;
}

std::uint32_t ArmEabi::signalDescriptor(const std::array<std::uint32_t,16>& r) {
    if (r[2]!=8) return error(EINVAL);
    std::array<std::uint8_t,8> mask{};
    if (!memory_.read(r[1],mask)) return error(EFAULT);
    const auto flags=r[7]==355?r[3]:0;
    if (flags&~(O_CLOEXEC|O_NONBLOCK)) return error(EINVAL);
    const auto set=unpackWord(mask)&~kUnmaskable;
    if (r[0]==UINT32_MAX) {
        auto file=std::make_shared<OpenFile>(OpenFile{FileKind::Signal,(flags&O_NONBLOCK)|O_RDWR});
        file->path="anon_inode:[signalfd]";
        file->signal_set=set;
        return installDescriptor(0,std::move(file),(flags&O_CLOEXEC)!=0);
    }
    const auto* desc=descriptor(r[0]);
    if (!desc) return error(EBADF);
    auto& file=*desc->file;
    if (file.kind!=FileKind::Signal) return error(EINVAL);
    // Changing a shared mask can expose previously hidden queued signals.
    file.signal_set=set;
    file.read_sequence=++signal_sequence_;
    if (live_threads_>1) switch_requested_=true;
    return r[0];
}

std::uint64_t ArmEabi::readSequence(const OpenFile& file,const Thread& thread) const {
    if (file.kind!=FileKind::Signal) return file.read_sequence;
    return std::max({file.read_sequence,thread.pending.latest(file.signal_set),
                     process_pending_.latest(file.signal_set)});
}

std::uint32_t ArmEabi::readSignalDescriptor(Thread& thread,std::uint64_t mask,IoVector dst) {
    constexpr std::uint32_t record_size=128;
    if (dst.size<record_size) return error(EINVAL);
    if (std::uint64_t{dst.address}+dst.size>(std::uint64_t{1}<<32)) return error(EFAULT);
    std::uint32_t bytes=0;
    while (dst.size-bytes>=record_size) {
        const auto info=dequeueSignal(thread,mask);
        if (!info) break;
        if (!memory_.write(dst.address+bytes,signalRecord(*info))) return bytes?bytes:error(EFAULT);
        bytes+=record_size;
    }
    return bytes?bytes:error(EAGAIN);
}

std::uint32_t ArmEabi::pendingSignals(std::uint32_t address,std::uint32_t size) {
    if (size>8) return error(EINVAL);
    const auto& thread=currentThread();
    const auto mask=(thread.pending.mask|process_pending_.mask)&thread.signal_mask;
    const auto bytes=packWords<8>(std::array{mask});
    return memory_.write(address,std::span{bytes}.first(size))?0:error(EFAULT);
}

ArmEabi::ScheduleResult ArmEabi::deliverSignal(Thread& thread) {
    for (;;) {
        const auto info=dequeueSignal(thread,~thread.signal_mask);
        if (!info) return ScheduleResult::Resumed;
        const auto number=(*info)[0];
        auto& action=signal_actions_[number-1];
        if (ignored(action.handler,number)) continue;
        if (action.handler==kDefault) {
            terminating_signal=number;
            return ScheduleResult::SignalTerminated;
        }
        return enterHandler(thread,*info);
    }
}

ArmEabi::ScheduleResult ArmEabi::enterHandler(Thread& thread,const Info& info,FaultContext fault) {
    const auto number=info[0];
    auto& action=signal_actions_[number-1];
    const auto active_mask=thread.signal_mask;
    if (thread.wait) interruptWait(thread,action);
    if (!buildSignalFrame(thread,action,info,fault)) return ScheduleResult::SignalFrameFault;
    ++signals_delivered;
    thread.signal_mask=active_mask|action.mask;
    if (!(action.flags&kNoDefer)) thread.signal_mask|=signalBit(number);
    if (action.flags&kResetHand) action.handler=kDefault;
    return ScheduleResult::Resumed;
}

ArmEabi::ScheduleResult ArmEabi::deliverFault(const ThreadContext& context,CpuFault fault) {
    // Synchronous exceptions belong to the instruction's thread. They cannot
    // wake a different thread or be consumed by sigwait or signalfd.
    Info info{};
    FaultContext saved{fault.address,fault.write?kFaultWrite:0};
    switch (fault.kind) {
    case CpuFault::Unmapped: info={SIGSEGV,0,SEGV_MAPERR,fault.address};break;
    case CpuFault::Protection: info={SIGSEGV,0,SEGV_ACCERR,fault.address};break;
    case CpuFault::Backing: info={SIGBUS,0,BUS_ADRERR,fault.address};break;
    case CpuFault::Alignment: info={SIGBUS,0,BUS_ADRALN,fault.address};break;
    case CpuFault::Undefined: info={SIGILL,0,ILL_ILLOPC,fault.address};saved={};break;
    case CpuFault::Breakpoint: info={SIGTRAP,0,TRAP_BRKPT,fault.address};saved={};break;
    }
    auto& thread=currentThread();
    const auto number=info[0];
    const auto handler=signal_actions_[number-1].handler;
    if (handler==kDefault || handler==kIgnore || (thread.signal_mask&signalBit(number))) {
        terminating_signal=number;
        return ScheduleResult::SignalTerminated;
    }
    thread.context=context;
    return enterHandler(thread,info,saved);
}

std::uint32_t ArmEabi::suspendSignal(const std::array<std::uint32_t,16>& r) {
    std::optional<std::uint64_t> mask;
    if (r[7]==179) {
        if (r[1]!=8) return error(EINVAL);
        std::array<std::uint8_t,8> bytes{};
        if (!memory_.read(r[0],bytes)) return error(EFAULT);
        mask=unpackWord(bytes);
    } else if (r[7]==72) {
        mask=r[2];
    }
    return park(0,0,std::nullopt,error(EINTR),{},mask);
}

std::optional<std::uint32_t> ArmEabi::receiveSignal(Thread& thread,const PendingSignal& wait) {
    const auto info=dequeueSignal(thread,wait.set);
    if (!info) return std::nullopt;
    if (wait.address) {
        if (!memory_.write(wait.address,std::bit_cast<std::array<std::uint8_t,sizeof(Info)>>(*info))) return error(EFAULT);
    }
    return (*info)[0];
}

std::uint32_t ArmEabi::waitSignal(const std::array<std::uint32_t,16>& r) {
    if (r[3]!=8) return error(EINVAL);
    std::array<std::uint8_t,8> mask{};
    if (!memory_.read(r[0],mask)) return error(EFAULT);
    std::optional<Deadline> deadline;
    if (r[2]) {
        deadline.emplace();
        if (const auto failure=readDeadline(r[2],r[7]==421?8:4,CLOCK_MONOTONIC,false,*deadline))
            return error(failure);
    }
    const PendingSignal wait{unpackWord(mask)&~kUnmaskable,r[1]};
    if (const auto received=receiveSignal(currentThread(),wait)) return *received;
    if (deadline && timeToDeadline(*deadline)==std::chrono::nanoseconds::zero()) return error(EAGAIN);
    return park(0,0,deadline,error(EAGAIN),wait);
}
}
