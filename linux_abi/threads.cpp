#include "arm_eabi.h"
#include "arm_signal.h"
#include "arm_wire.h"

#include <algorithm>
#include <bit>
#include <cerrno>
#include <ctime>
#include <linux/futex.h>
#include <linux/sched.h>
#include <thread>
#include <utility>

namespace a32bridge {
namespace {
using namespace std::chrono;
using arm_wire::packWords;
using arm_wire::unpackWord;
constexpr std::uint32_t kAllFutexBits=UINT32_MAX;
constexpr std::uint64_t kNanosPerSecond=1000000000;
constexpr auto kClockCheckInterval=milliseconds{10};

std::optional<std::uint32_t> readWord(const GuestMemory& memory,std::uint32_t address) {
    std::array<std::uint8_t,4> data{};
    if (!memory.read(address,data)) return std::nullopt;
    return static_cast<std::uint32_t>(unpackWord(data));
}
}

std::uint64_t ArmEabi::threadQuantum() const {
    const auto& thread=currentThread();
    if (!hasPeer()) return defaultQuantum;
    // Switching threads entails saving all vector registers and sampling
    // per-thread CPU usage. Amortize this in interactive applications only.
    // Guest timers and realtime scheduling retain their original precision.
    const auto scale=idle_.presenting() && !timers_active_ && !realtime_threads_?4u:1u;
    if (!affinity_width_ && thread.quantum==defaultQuantum) return scale*defaultQuantum;
    // Every occupied guest CPU gets a turn. Threads placed on the same
    // logical CPU split that turn, without pinning the Android UI or JIT.
    unsigned sharing=1;
    bool competing=false;
    for (const auto& peer:threads_) {
        if (peer.status!=ThreadStatus::Runnable || &peer==&thread) continue;
        competing=true;
        if (affinity_width_ && peer.cpu==thread.cpu) ++sharing;
    }
    if (!competing) return scale*defaultQuantum;
    const auto weighted=std::max(64u,thread.quantum/sharing);
    if (timers_active_) return std::min(weighted,defaultQuantum);
    return (thread.policy&~SCHED_RESET_ON_FORK)==SCHED_IDLE?weighted:scale*weighted;
}

void ArmEabi::placeThread(Thread& thread) {
    // Prefer the least populated CPU in the allowed set. The mask is
    // checked before committing it, so at least one candidate always exists.
    std::array<std::uint8_t,1024> load{};
    for (const auto& other:threads_)
        if (&other!=&thread && other.status!=ThreadStatus::Free && other.cpu<load.size()) ++load[other.cpu];
    unsigned best=load.size();
    for (unsigned i=0;i<affinity_width_;++i) {
        for (unsigned bits=thread.allowed[i];bits;bits&=bits-1) {
            const auto id=i*8+std::countr_zero(bits);
            if (best==load.size() || load[id]<load[best]) best=id;
            if (!load[id]) { thread.cpu=id;return; }
        }
    }
    thread.cpu=best;
}

ArmEabi::Thread* ArmEabi::findThread(std::uint32_t tid) {
    if (!tid) return &currentThread();
    const auto it=std::find_if(threads_.begin(),threads_.end(),[tid](const Thread& thread) {
        return thread.status!=ThreadStatus::Free && thread.tid==tid;
    });
    return it==threads_.end()?nullptr:&*it;
}

std::uint32_t ArmEabi::cloneThread(const std::array<std::uint32_t,16>& r) {
    constexpr std::uint32_t shared=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD;
    constexpr std::uint32_t supported=shared|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_SETTID|CLONE_CHILD_CLEARTID;
    const auto flags=r[0];
    if ((flags&shared)!=shared || flags&~supported) {
        if (unsupported.size()<32) unsupported.push_back(r[7]);
        return error(ENOSYS);
    }
    if (r[1]<8 || r[1]%8) return error(EINVAL);
    if (!memory_.access(r[1]-8,8,Write) ||
        ((flags&CLONE_PARENT_SETTID) && !memory_.access(r[2],4,Write)) ||
        ((flags&CLONE_CHILD_SETTID) && !memory_.access(r[4],4,Write))) return error(EFAULT);

    if (next_tid_>FUTEX_TID_MASK) return error(EAGAIN);
    auto slot=std::find_if(threads_.begin()+1,threads_.end(),[](const Thread& thread) {
        return thread.status==ThreadStatus::Free;
    });
    if (slot==threads_.end()) {
        const auto limit=memory_.isApplication()?kApplicationThreadLimit:kThreadLimit;
        if (threads_.size()>=limit) return error(EAGAIN);
        threads_.emplace_back();
        slot=threads_.end()-1;
    } else *slot={};
    const auto tid=next_tid_++;
    const auto bytes=packWords<4>(std::array<std::uint64_t,1>{tid});
    if (flags&CLONE_PARENT_SETTID) memory_.write(r[2],bytes);
    if (flags&CLONE_CHILD_SETTID) memory_.write(r[4],bytes);
    slot->tid=tid;
    slot->clear_tid=(flags&CLONE_CHILD_CLEARTID)?r[4]:0;
    slot->name=currentThread().name;
    slot->signal_mask=currentThread().signal_mask;
    slot->policy=currentThread().policy&~SCHED_RESET_ON_FORK;
    slot->rt_priority=currentThread().rt_priority;
    const bool reset=currentThread().policy&SCHED_RESET_ON_FORK;
    if (reset && slot->rt_priority) {
        slot->policy=SCHED_OTHER;
        slot->rt_priority=0;
    }
    if (slot->rt_priority) ++realtime_threads_;
    updateNice(*slot,reset?std::max(0,currentThread().nice):currentThread().nice);
    if (affinity_width_) {
        slot->allowed=currentThread().allowed;
        placeThread(*slot);
    }
    slot->status=ThreadStatus::Runnable;
    pending_spawn_=Spawn{static_cast<std::size_t>(slot-threads_.begin()),r[1],
                         (flags&CLONE_SETTLS)?std::optional{r[3]}:std::nullopt};
    ++threads_created;
    peak_threads=std::max(peak_threads,++live_threads_);
    switch_requested_=true;
    return tid;
}

void ArmEabi::exitThread(int status,bool group) {
    auto& thread=currentThread();
    if (!group && !posix_timers_.empty()) detachTimers(thread.tid);
    if (thread.robust_list) releaseRobustList(thread);
    if (thread.clear_tid && memory_.write(thread.clear_tid,std::array<std::uint8_t,4>{}))
        wake(thread.clear_tid,1,kAllFutexBits);
    if (thread.rt_priority) --realtime_threads_;
    thread.status=ThreadStatus::Free;
    --live_threads_;
    if (running_==0) leader_exit_status_=status;
    if (group) exit_status=status;
    else if (!live_threads_) exit_status=leader_exit_status_.value_or(status);
    else switch_requested_=true;
}

bool ArmEabi::deferPresentation(steady_clock::time_point target) {
    const auto delay=duration_cast<nanoseconds>(target-steady_clock::now());
    if (delay<=nanoseconds::zero()) return false;
    timespec now{};
    if (::clock_gettime(CLOCK_MONOTONIC,&now)) return false;
    const auto nanos=static_cast<std::uint64_t>(now.tv_nsec)+delay.count();
    const Deadline limit{static_cast<std::uint64_t>(now.tv_sec)+nanos/kNanosPerSecond,
                         static_cast<std::uint32_t>(nanos%kNanosPerSecond),CLOCK_MONOTONIC};
    // The private marker precedes the real swap. Preserve the caller's
    // arguments even when a signal interrupts this wait.
    auto& thread=currentThread();
    thread.wait=Wait{0,0,0,limit,0,PendingPresentation{},{}};
    thread.status=ThreadStatus::Waiting;
    switch_requested_=true;
    return true;
}

bool ArmEabi::deferHostCall(HostCompletion done) {
    if (!done || done->load(std::memory_order_acquire)) return false;
    auto& thread=currentThread();
    thread.wait=Wait{0,0,0,{},0,std::move(done),{}};
    thread.status=ThreadStatus::Waiting;
    switch_requested_=true;
    return true;
}

void ArmEabi::completeWait(Thread& thread,std::uint32_t value) {
    if (!std::holds_alternative<PendingPresentation>(thread.wait->operation) &&
        !std::holds_alternative<HostCompletion>(thread.wait->operation)) {
        thread.wait_result=WaitResult{thread.wait->syscall_index,value};
        thread.context.registers[0]=value;
    }
    if (thread.wait->saved_signal_mask) thread.signal_mask=*thread.wait->saved_signal_mask;
    thread.wait.reset();
    thread.status=ThreadStatus::Runnable;
}

void ArmEabi::interruptWait(Thread& thread,const SignalAction& action) {
    const auto& wait=*thread.wait;
    auto result=error(EINTR);
    auto& cpu=thread.context;
    const auto* transfer=std::get_if<PendingTransfer>(&wait.operation);
    const auto* send=std::get_if<PendingCopy>(&wait.operation);
    if (send && send->sendfile() && send->offset_address &&
        !writeFileOffset(send->offset_address,send->wide(),send->position)) {
        result=error(EFAULT);
    } else if (transfer && transfer->transferred) {
        // A prefix of a large write is already visible to readers. Replaying
        // the SVC, even under SA_RESTART, would deliver that prefix twice.
        result=transfer->transferred;
    } else if (action.flags&arm_signal::kRestart) {
        // No bytes transferred. Re-execute the guest SVC so descriptor
        // changes made in the handler are visible on restart.
        if (transfer || send || (wait.address && !wait.deadline)) {
            result=transfer?transfer->fd:send?send->first_fd:wait.address;
            cpu.registers[15]-=(cpu.cpsr&arm_signal::kThumb)?2:4;
        }
    }
    if (const auto* sleep=std::get_if<PendingSleep>(&wait.operation)) {
        if (sleep->remainder && !writeRemainder(sleep->remainder,*wait.deadline,sleep->wide,false))
            result=error(EFAULT);
    }
    if (const auto* poll=std::get_if<PendingPoll>(&wait.operation)) {
        if (poll->timeout_address) writeRemainder(poll->timeout_address,*wait.deadline,poll->wide,false,poll->timeval());
    }
    completeWait(thread,result);
}

std::uint32_t ArmEabi::wake(std::uint32_t address,std::uint32_t limit,std::uint32_t mask) {
    std::uint32_t woken=0;
    for (auto& thread:threads_) {
        if (woken>=limit) break;
        if (thread.wait && thread.wait->address==address && (thread.wait->mask&mask)) {
            const bool expired=thread.wait->deadline && timeToDeadline(*thread.wait->deadline)==nanoseconds::zero();
            completeWait(thread,expired?error(ETIMEDOUT):0);
            if (!expired) ++woken;
        }
    }
    return woken;
}

std::uint32_t ArmEabi::requeue(const std::array<std::uint32_t,16>& r,bool compare) {
    if (r[4]%4 || r[2]>INT32_MAX || r[3]>INT32_MAX) return error(EINVAL);
    if (!memory_.access(r[0],4,Read) || !memory_.access(r[4],4,Read)) return error(EFAULT);
    if (compare) {
        const auto value=readWord(memory_,r[0]);
        if (!value) return error(EFAULT);
        if (*value!=r[5]) return error(EAGAIN);
    }
    const auto woken=wake(r[0],r[2],kAllFutexBits);
    std::uint32_t moved=0;
    for (auto& thread:threads_) {
        if (moved>=r[3]) break;
        if (!thread.wait || !thread.wait->mask || thread.wait->address!=r[0]) continue;
        if (thread.wait->deadline && timeToDeadline(*thread.wait->deadline)==nanoseconds::zero()) {
            completeWait(thread,error(ETIMEDOUT));
            continue;
        }
        thread.wait->address=r[4];
        ++moved;
    }
    return woken+moved;
}

std::uint32_t ArmEabi::getRobustList(std::uint32_t tid,std::uint32_t head,std::uint32_t size) {
    const auto* thread=findThread(tid);
    if (!thread) return error(ESRCH);
    if (!memory_.access(head,4,Write) || !memory_.access(size,4,Write)) return error(EFAULT);
    memory_.write(size,packWords<4>(std::array<std::uint64_t,1>{12}));
    memory_.write(head,packWords<4>(std::array<std::uint64_t,1>{thread->robust_list}));
    return 0;
}

void ArmEabi::releaseRobustList(const Thread& thread) {
    constexpr unsigned list_limit=2048;
    const auto head=thread.robust_list;
    std::array<std::uint8_t,12> fields{};
    if (head%4 || !memory_.read(head,fields)) return;
    const auto offset=std::bit_cast<std::int32_t>(static_cast<std::uint32_t>(unpackWord(std::span{fields}.subspan(4,4))));
    auto entry=static_cast<std::uint32_t>(unpackWord(std::span{fields}.first(4)));
    const auto pending=static_cast<std::uint32_t>(unpackWord(std::span{fields}.last(4)));

    // ARM32 robust lists encode priority inheritance in bit zero of each entry.
    const auto release=[&](std::uint32_t item,bool pending_operation) {
        if (item&1u) return true;
        const auto address=std::int64_t{item}+offset;
        if (address<0 || address>UINT32_MAX || address%4) return false;
        const auto word_address=static_cast<std::uint32_t>(address);
        const auto value=readWord(memory_,word_address);
        if (!value) return false;
        const auto owner=*value&FUTEX_TID_MASK;
        if (pending_operation && !owner) {
            wake(word_address,1,kAllFutexBits);
            return true;
        }
        if (owner!=thread.tid) return true;
        const auto new_value=(*value&FUTEX_WAITERS)|FUTEX_OWNER_DIED;
        if (!memory_.write(word_address,packWords<4>(std::array<std::uint64_t,1>{new_value}))) return false;
        if (*value&FUTEX_WAITERS) wake(word_address,1,kAllFutexBits);
        return true;
    };
    for (unsigned count=0;(entry&~1u)!=head && count<list_limit;++count) {
        const auto address=entry&~1u;
        if (address%4) return;
        const auto next=readWord(memory_,address);
        if (!next || (address!=(pending&~1u) && !release(entry,false))) return;
        entry=*next;
    }
    if (pending) release(pending,true);
}

std::chrono::nanoseconds ArmEabi::timeToDeadline(const Deadline& deadline) {
    timespec now{};
    if (::clock_gettime(deadline.clock,&now)) return nanoseconds::zero();
    const auto seconds=static_cast<std::uint64_t>(now.tv_sec);
    if (deadline.seconds<seconds) return nanoseconds::zero();
    const auto elapsed_seconds=deadline.seconds-seconds;
    if (elapsed_seconds>1) return kClockCheckInterval;
    return std::clamp(nanoseconds{elapsed_seconds*kNanosPerSecond+deadline.nanos}-nanoseconds{now.tv_nsec},
                      nanoseconds::zero(),duration_cast<nanoseconds>(kClockCheckInterval));
}

int ArmEabi::readDeadline(std::uint32_t address,std::size_t width,int clock,bool absolute,Deadline& deadline,bool timeval) {
    std::array<std::uint8_t,16> time{};
    if (!memory_.read(address,std::span{time}.first(2*width))) return EFAULT;
    auto seconds=unpackWord(std::span{time}.first(width));
    auto nanos=unpackWord(std::span{time}.subspan(width,width));
    if (seconds>(width==8?INT64_MAX:INT32_MAX)) return EINVAL;
    if (timeval) {
        if (nanos>INT32_MAX) return EINVAL;
        seconds+=nanos/1000000;
        nanos=(nanos%1000000)*1000;
    } else if (nanos>=kNanosPerSecond) return EINVAL;
    if (!absolute) {
        if (clock==CLOCK_REALTIME) clock=CLOCK_MONOTONIC;
        timespec now{};
        if (::clock_gettime(clock,&now)) return errno;
        nanos+=now.tv_nsec;
        seconds+=static_cast<std::uint64_t>(now.tv_sec)+nanos/kNanosPerSecond;
        nanos%=kNanosPerSecond;
    }
    deadline=Deadline{seconds,static_cast<std::uint32_t>(nanos),clock};
    return 0;
}

bool ArmEabi::writeRemainder(std::uint32_t address,const Deadline& deadline,bool wide,bool expired,bool timeval) {
    std::array<std::uint64_t,2> remaining{};
    if (!expired) {
        timespec now{};
        if (::clock_gettime(deadline.clock,&now)) return false;
        const auto seconds=static_cast<std::uint64_t>(now.tv_sec);
        if (deadline.seconds>seconds || (deadline.seconds==seconds && deadline.nanos>now.tv_nsec)) {
            remaining[0]=deadline.seconds-seconds;
            const auto nanos=static_cast<std::int64_t>(deadline.nanos)-now.tv_nsec;
            if (nanos<0) --remaining[0];
            remaining[1]=nanos<0?1000000000+nanos:nanos;
        }
    }
    if (timeval) remaining[1]/=1000;
    return wide?memory_.write(address,packWords<8>(remaining)):memory_.write(address,packWords<4>(remaining));
}

std::uint32_t ArmEabi::park(std::uint32_t address,std::uint32_t mask,std::optional<Deadline> deadline,
                           std::uint32_t timeout_result,PendingOperation operation,
                           std::optional<std::uint64_t> temporary_mask) {
    auto& thread=currentThread();
    thread.wait=Wait{address,mask,syscall_count-1,deadline,timeout_result,std::move(operation),{}};
    if (temporary_mask) {
        thread.wait->saved_signal_mask=thread.signal_mask;
        thread.signal_mask=*temporary_mask&~arm_signal::kUnmaskable;
    }
    thread.status=ThreadStatus::Waiting;
    switch_requested_=true;
    return 0;
}

std::uint32_t ArmEabi::sleep(const std::array<std::uint32_t,16>& r) {
    const bool legacy=r[7]==162;
    const auto clock=legacy?CLOCK_MONOTONIC:static_cast<int>(r[0]);
    if (!legacy && (r[1]&~TIMER_ABSTIME)) return error(EINVAL);
    if (clock!=CLOCK_MONOTONIC && clock!=CLOCK_REALTIME && clock!=CLOCK_BOOTTIME && clock!=CLOCK_TAI)
        return error(EINVAL);
    Deadline deadline{};
    if (const auto failure=readDeadline(r[legacy?0:2],r[7]==407?8:4,clock,!legacy && r[1],deadline))
        return error(failure);
    if (timeToDeadline(deadline)==nanoseconds::zero()) return 0;
    const auto remainder=legacy?r[1]:(r[1]&TIMER_ABSTIME)?0:r[3];
    return park(0,0,deadline,0,PendingSleep{remainder,r[7]==407});
}

std::optional<std::uint32_t> ArmEabi::futex(const std::array<std::uint32_t,16>& r) {
    const auto operation=r[1]&~(FUTEX_PRIVATE_FLAG|FUTEX_CLOCK_REALTIME);
    const bool bitset=operation==FUTEX_WAIT_BITSET || operation==FUTEX_WAKE_BITSET;
    const bool wait=operation==FUTEX_WAIT || operation==FUTEX_WAIT_BITSET;
    const bool requeues=operation==FUTEX_REQUEUE || operation==FUTEX_CMP_REQUEUE;
    if (!wait && !requeues && operation!=FUTEX_WAKE && operation!=FUTEX_WAKE_BITSET) return std::nullopt;
    if (r[0]%4 || (bitset && !r[5]) || ((r[1]&FUTEX_CLOCK_REALTIME) && operation!=FUTEX_WAIT_BITSET))
        return error(EINVAL);
    const auto mask=bitset?r[5]:kAllFutexBits;
    if (requeues) return requeue(r,operation==FUTEX_CMP_REQUEUE);
    if (!wait) return r[2]<=INT32_MAX?wake(r[0],r[2],mask):error(EINVAL);

    std::optional<Deadline> deadline;
    if (r[3]) {
        const int clock=(r[1]&FUTEX_CLOCK_REALTIME)?CLOCK_REALTIME:CLOCK_MONOTONIC;
        deadline.emplace();
        if (const auto failure=readDeadline(r[3],r[7]==422?8:4,clock,bitset,*deadline)) return error(failure);
    }
    const auto word=readWord(memory_,r[0]);
    if (!word) return error(EFAULT);
    if (*word!=r[2]) return error(EAGAIN);
    if (deadline && timeToDeadline(*deadline)==nanoseconds::zero()) return error(ETIMEDOUT);

    return park(r[0],mask,deadline,error(ETIMEDOUT));
}

bool ArmEabi::continueAfterQuantum() {
    const auto& thread=currentThread();
    if (switch_requested_ || thread.status!=ThreadStatus::Runnable) return false;
    if (!hasPeer()) {
        if (timers_active_) pollSignalTimers();
        return !switch_requested_ && !((thread.pending.mask|process_pending_.mask)&~thread.signal_mask);
    }
    // A futex is woken explicitly on this executor. A plain sleep can
    // otherwise end only through a signal or a deadline. Avoid saving and
    // restoring the full register bank when nobody else can run. All other
    // waits (including descriptor IO) need the normal scheduler pass.
    if (timers_active_ || process_pending_.mask || thread.pending.mask) return false;
    const Deadline* earliest=nullptr;
    for (const auto& peer:threads_) {
        if (&peer==&thread || peer.status==ThreadStatus::Free) continue;
        if (peer.status!=ThreadStatus::Waiting || peer.pending.mask || !peer.wait) return false;
        const auto& wait=*peer.wait;
        if (!std::holds_alternative<std::monostate>(wait.operation) &&
            !std::holds_alternative<PendingSleep>(wait.operation) &&
            !std::holds_alternative<PendingPresentation>(wait.operation)) return false;
        if (!wait.deadline) continue;
        const auto& limit=*wait.deadline;
        if (limit.clock!=CLOCK_MONOTONIC) return false;
        if (!earliest || limit.seconds<earliest->seconds ||
            (limit.seconds==earliest->seconds && limit.nanos<earliest->nanos)) earliest=&limit;
    }
    return !earliest || timeToDeadline(*earliest)>nanoseconds::zero();
}

ArmEabi::ScheduleResult ArmEabi::schedule(const ThreadContext& context) {
    currentThread().context=context;
    if (std::exchange(returning_from_signal_,false) && !restoreSignalFrame(currentThread()))
        return ScheduleResult::SignalFrameFault;
    if (const auto spawn=std::exchange(pending_spawn_,std::nullopt)) {
        auto& child=threads_[spawn->slot].context;
        child=context;
        child.registers[0]=0;
        child.registers[13]=spawn->stack;
        if (spawn->thread_pointer) child.thread_pointer=*spawn->thread_pointer;
    }
    const bool yielded=std::exchange(yielded_,false);
    switch_requested_=false;
    for (;;) {
        bool io_progress=false;
        std::optional<nanoseconds> next_deadline;
        const auto consider=[&](nanoseconds delay) {
            next_deadline=next_deadline?std::min(*next_deadline,delay):delay;
        };
        if (timers_active_) {
            if (const auto delay=pollSignalTimers()) consider(*delay);
            switch_requested_=false; // This scheduler pass will handle pending notifications.
        }
        for (auto& thread:threads_) {
            if (!thread.wait) continue;
            if (auto* host=std::get_if<HostCompletion>(&thread.wait->operation)) {
                if ((*host)->load(std::memory_order_acquire)) completeWait(thread,0);
                else consider(microseconds{500}); // only sleep when no guest is runnable
                continue;
            }
            // Untimed futex waits require neither IO polling nor timers.
            if (!thread.wait->deadline && std::holds_alternative<std::monostate>(thread.wait->operation))
                continue;
            const auto delay=thread.wait->deadline?std::optional{timeToDeadline(*thread.wait->deadline)}:std::nullopt;
            const bool expired=delay && *delay==nanoseconds::zero();
            const auto* signal=std::get_if<PendingSignal>(&thread.wait->operation);
            const auto* transfer=std::get_if<PendingTransfer>(&thread.wait->operation);
            const auto before=transfer?transfer->transferred:0;
            const auto result=signal?receiveSignal(thread,*signal):resumeIo(thread,expired);
            if (transfer && transfer->transferred!=before) io_progress=true;
            if (result) {
                completeWait(thread,*result);
                continue;
            }
            if (expired) {
                completeWait(thread,thread.wait->timeout_result);
                continue;
            }
            if (delay) consider(*delay);
            if (const auto delay=ioDelay(thread.wait->operation)) consider(*delay);
        }
        // All threads run on one executor. Round-robin peers rotate at a
        // quantum boundary. A running FIFO peer keeps an equal-priority turn
        // until it blocks, exits or calls sched_yield.
        std::size_t first=running_+1;
        if (realtime_threads_) {
            const auto& active=currentThread();
            std::uint32_t highest=0;
            if (!yielded && active.status==ThreadStatus::Runnable &&
                (active.policy&~SCHED_RESET_ON_FORK)==SCHED_FIFO) {
                highest=active.rt_priority;
                first=running_;
            }
            for (std::size_t step=1;step<=threads_.size();++step) {
                const auto index=(running_+step)%threads_.size();
                const auto& peer=threads_[index];
                if (peer.status==ThreadStatus::Runnable && peer.rt_priority>highest) {
                    first=index;
                    highest=peer.rt_priority;
                }
            }
        }
        for (std::size_t step=0;step<threads_.size();++step) {
            const auto candidate=(first+step)%threads_.size();
            auto& thread=threads_[candidate];
            if (thread.status==ThreadStatus::Free) continue;
            // Deliver signals after the private call returns. Its Java
            // objects and the caller's array are still in use until then.
            if (thread.wait && std::holds_alternative<HostCompletion>(thread.wait->operation)) continue;
            if ((thread.pending.mask|process_pending_.mask)&~thread.signal_mask) {
                const auto result=deliverSignal(thread);
                if (result!=ScheduleResult::Resumed) return result;
            }
            if (thread.status==ThreadStatus::Runnable) {
                accountSwitch(candidate);
                switch_requested_=false;
                return ScheduleResult::Resumed;
            }
        }
        // A large pipe write can wake a reader already visited above while the
        // writer itself stays blocked. Repeat only on actual forward progress.
        if (io_progress) continue;
        if (!next_deadline) return ScheduleResult::Deadlock;
        if (idle_.left()<=nanoseconds::zero()) return ScheduleResult::IdleTimeout;
        const auto start=steady_clock::now();
        std::this_thread::sleep_for(std::min(idle_.left(),*next_deadline));
        idle_.charge(steady_clock::now()-start);
    }
}

std::optional<ArmEabi::WaitResult> ArmEabi::takeWaitResult() {
    return std::exchange(currentThread().wait_result,std::nullopt);
}
}
