#include "arm_eabi.h"
#include "arm_wire.h"

#include <algorithm>
#include <bit>
#include <cerrno>
#include <ctime>
#include <fcntl.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <sys/timerfd.h>

namespace a32bridge {
namespace {
using arm_wire::packWords;
using arm_wire::unpackWord;
constexpr std::uint64_t kSecond=1000000000,kMaxTimestamp=INT64_MAX;

std::uint64_t addTime(std::uint64_t first,std::uint64_t second) {
    return first+std::min(second,kMaxTimestamp-first);
}

std::uint64_t toNanos(std::uint64_t seconds,std::uint64_t nanos) {
    return seconds>kMaxTimestamp/kSecond?kMaxTimestamp:addTime(seconds*kSecond,nanos);
}

std::optional<std::uint64_t> clockNanos(int clock) {
    timespec now{};
    if (::clock_gettime(clock,&now)) return std::nullopt;
    return toNanos(static_cast<std::uint64_t>(now.tv_sec),now.tv_nsec);
}

std::optional<std::uint64_t> intervalNow(unsigned which) {
    if (which==ITIMER_REAL) return clockNanos(CLOCK_MONOTONIC);
    // The guest's threads time-share one executor. Charge only this
    // executor, never the rest of the host app or time asleep in a wait.
    rusage usage{};
    if (::getrusage(RUSAGE_THREAD,&usage)) return std::nullopt;
    const auto user=toNanos(usage.ru_utime.tv_sec,usage.ru_utime.tv_usec*1000);
    if (which==ITIMER_VIRTUAL) return user;
    return addTime(user,toNanos(usage.ru_stime.tv_sec,usage.ru_stime.tv_usec*1000));
}
}

ArmEabi::Deadline ArmEabi::timerDeadline(const Timer& timer) {
    return {timer.next/kSecond,static_cast<std::uint32_t>(timer.next%kSecond),timer.clock};
}

std::optional<std::uint64_t> ArmEabi::timerNow(const Timer& timer) {
    if (!timer.cpu) return clockNanos(timer.clock);
    const auto now=CpuUsage::sample();
    if (!now) return std::nullopt;
    const auto value=cpuNanos(*timer.cpu,*now);
    if (!value) errno=ESRCH;
    return value;
}

void ArmEabi::advanceTimer(Timer& timer,std::uint64_t now) {
    if (!timer.next || now<timer.next) return;
    std::uint64_t expirations=1;
    if (timer.period) {
        const auto elapsed=now-timer.next;
        expirations+=elapsed/timer.period;
        timer.next=addTime(now,timer.period-elapsed%timer.period);
    } else timer.next=0;
    timer.expirations+=std::min(expirations,UINT64_MAX-timer.expirations);
}

std::uint32_t ArmEabi::intervalTimer(const std::array<std::uint32_t,16>& r) {
    const auto which=r[0];
    if (which>=interval_timers_.size()) return error(EINVAL);
    const bool setting=r[7]==104;
    const auto output=setting?r[2]:r[1];
    std::array<std::uint32_t,4> value{};
    if (setting && r[1]) {
        std::array<std::uint8_t,16> bytes{};
        if (!memory_.read(r[1],bytes)) return error(EFAULT);
        value=std::bit_cast<decltype(value)>(bytes);
        if (value[0]>INT32_MAX || value[1]>=1000000 || value[2]>INT32_MAX || value[3]>=1000000)
            return error(EINVAL);
    }
    const auto now=intervalNow(which);
    if (!now) return error(errno);
    auto& timer=interval_timers_[which];
    const auto left=timer.next>*now && !timer.expirations?timer.next-*now:0;
    const std::array<std::uint64_t,4> old{timer.period/kSecond,timer.period%kSecond/1000,
                                         left/kSecond,left%kSecond/1000};
    if (setting) {
        // setitimer also accepts a null new value to disarm. Read it before
        // writing the previous value so overlapping guest buffers work.
        timer={};
        const auto duration=toNanos(value[2],value[3]*1000);
        if (duration) {
            timer.next=addTime(*now,duration);
            timer.period=toNanos(value[0],value[1]*1000);
            timers_active_=true;
            switch_requested_=true;
        } else refreshTimers();
    }
    if ((!setting || output) && !memory_.write(output,packWords<4>(old))) return error(EFAULT);
    return 0;
}

void ArmEabi::resumeIntervalTimer() {
    auto& timer=interval_timers_[ITIMER_REAL];
    if (!timer.expirations || !timer.next) return;
    // Linux rearms a periodic ITIMER_REAL on dequeue of the process
    // SIGALRM. Skip missed periods without drifting from the original phase.
    if (const auto now=intervalNow(ITIMER_REAL)) advanceTimer(timer,*now);
    timer.expirations=0;
    timers_active_=true;
    switch_requested_=true;
}

void ArmEabi::refreshTimers() {
    timers_active_=std::any_of(interval_timers_.begin(),interval_timers_.end(),
        [](const Timer& item) { return item.next && !item.expirations; }) ||
        std::any_of(posix_timers_.begin(),posix_timers_.end(),
        [](const auto& item) { return item.second.active(); });
}

void ArmEabi::consumeNotification(SignalQueue::Entry& entry) {
    auto it=posix_timers_.find(entry.info[3]);
    if (it==posix_timers_.end() || it->second.queued!=entry.sequence) return;
    auto& event=it->second;
    event.queued=0;
    auto& timer=event.time;
    // An earlier notification can still be read after disarming, or
    // before the newly installed deadline. Leave that new state intact.
    if (!timer.expirations) return;
    if (timer.next) {
        if (const auto now=timerNow(timer)) advanceTimer(timer,*now);
        timers_active_=true;
        switch_requested_=true;
    }
    // Include all periods missed while the one notification was queued.
    event.overrun=static_cast<std::uint32_t>(std::min<std::uint64_t>(INT32_MAX,timer.expirations-1));
    entry.info[4]+=std::min(event.overrun,INT32_MAX-entry.info[4]);
    timer.expirations=0;
}

void ArmEabi::discardNotifications(std::uint32_t signal) {
    for (auto& [id,event]:posix_timers_) {
        if (event.signal==signal && event.queued) {
            event.queued=0;
            if (event.time.expirations && event.time.next) {
                if (const auto now=timerNow(event.time)) advanceTimer(event.time,*now);
            }
            event.time.expirations=0;
        }
    }
    refreshTimers();
}

void ArmEabi::detachTimers(std::uint32_t tid) {
    // A SIGEV_THREAD_ID target is a thread identity, never a scheduler slot.
    // Keep the timer queryable after the thread exits.
    for (auto& [id,event]:posix_timers_) {
        // The owner of a CPU clock can differ from the notification target.
        // A departed owner stops the clock permanently, even on slot reuse.
        if (event.time.cpu && event.time.cpu->tid==tid) {
            event.time.next=0;
            event.time.expirations=0;
        }
        if (event.tid==tid) {
            event.signal=0;
            event.queued=0;
            event.time.expirations=0;
        }
    }
    refreshTimers();
}

std::optional<std::chrono::nanoseconds> ArmEabi::pollSignalTimers() {
    using namespace std::chrono;
    constexpr std::array<unsigned,3> signals{SIGALRM,SIGVTALRM,SIGPROF};
    std::optional<nanoseconds> delay;
    timers_active_=false;
    for (unsigned i=0;i<interval_timers_.size();++i) {
        auto& timer=interval_timers_[i];
        if (!timer.next || timer.expirations) continue;
        const auto now=intervalNow(i);
        if (!now) { timers_active_=true;continue; }
        if (*now>=timer.next) {
            advanceTimer(timer,*now);
            const unsigned number=signals[i];
            const arm_signal::Info info{number,0,SI_KERNEL};
            const auto result=sendSignal(0,number,true,&info);
            if (result && *result) {
                // Retain an undelivered event if the signal queue could not grow.
                timer.next=*now;
            } else if (i==ITIMER_REAL && (process_pending_.mask&arm_signal::signalBit(number))) {
                continue;
            }
            timer.expirations=0;
        }
        if (!timer.next) continue;
        timers_active_=true;
        // CPU timers cannot wake an executor that has no runnable threads.
        if (i==ITIMER_REAL) delay=nanoseconds{timer.next-*now};
    }
    if (posix_timers_.empty()) return delay;

    // Read each clock once per pass. If several periods elapsed in a single
    // quantum, queue notifications in deadline order, not creation order.
    std::array<std::optional<std::uint64_t>,CLOCK_TAI+1> sample{};
    std::optional<CpuUsage> cpu_sample;
    struct Due { std::uint64_t late; std::uint32_t id; PosixTimer* event; };
    std::array<Due,kTimerLimit> due;
    std::size_t count=0;
    const auto consider=[&](nanoseconds left) {
        delay=delay?std::min(*delay,left):left;
        timers_active_=true;
    };
    for (auto& [id,event]:posix_timers_) {
        if (!event.active()) continue;
        const auto& timer=event.time;
        std::optional<std::uint64_t> now;
        if (timer.cpu) {
            // A CPU clock is not a sleep deadline. If all guest threads
            // are parked there is no running thread to advance this clock.
            if (!cpu_sample) cpu_sample=CpuUsage::sample();
            if (cpu_sample) now=cpuNanos(*timer.cpu,*cpu_sample);
            if (!now || *now<timer.next) { timers_active_=true;continue; }
        } else {
            auto& wall=sample[timer.clock];
            if (!wall) wall=clockNanos(timer.clock);
            now=wall;
            if (!now) { consider(milliseconds{10});continue; }
        }
        if (*now>=timer.next) {
            due[count++]={*now-timer.next,id,&event};
            continue;
        }
        auto left=nanoseconds{timer.next-*now};
        if (timer.clock==CLOCK_REALTIME || timer.clock==CLOCK_TAI)
            left=std::min(left,duration_cast<nanoseconds>(milliseconds{10}));
        consider(left);
    }
    if (count>1) std::sort(due.begin(),due.begin()+count,[](const Due& a,const Due& b) {
        return a.late==b.late?a.id<b.id:a.late>b.late;
    });
    for (std::size_t i=0;i<count;++i) {
        auto& event=*due[i].event;
        auto& timer=event.time;
        const auto now=timer.next+due[i].late;
        const arm_signal::Info info{event.signal,0,static_cast<std::uint32_t>(SI_TIMER),
                                    due[i].id,0,event.value};
        const auto result=sendSignal(event.tid,event.signal,!event.tid,&info,&event.queued);
        if (result && *result) {
            // Defer until the queue can accept a notification. Do not lose
            // either the original deadline or its accumulated overruns.
            consider(milliseconds{1});
            continue;
        }
        advanceTimer(timer,now);
        if (!event.queued) {
            timer.expirations=0;
            if (timer.next && timer.cpu) timers_active_=true;
            else if (timer.next) consider(nanoseconds{timer.next-now});
        }
    }
    return delay;
}

int ArmEabi::readTimerSpec(Timer& timer,std::uint32_t address,bool wide,bool absolute) {
    const std::size_t width=wide?8:4;
    std::array<std::uint8_t,32> wire{};
    if (!memory_.read(address,std::span{wire}.first(4*width))) return EFAULT;
    std::array<std::uint64_t,4> words{};
    for (std::size_t i=0;i<words.size();++i) words[i]=unpackWord(std::span{wire}.subspan(i*width,width));
    const std::uint64_t second_limit=wide?INT64_MAX:INT32_MAX;
    if (words[0]>second_limit || words[1]>=kSecond || words[2]>second_limit || words[3]>=kSecond)
        return EINVAL;
    timer.expirations=0;
    timer.period=toNanos(words[0],words[1]);
    timer.next=toNanos(words[2],words[3]);
    timer.clock=timer.configured_clock;
    if (!absolute && timer.next) {
        if (timer.clock==CLOCK_REALTIME) timer.clock=CLOCK_MONOTONIC;
        const auto now=timerNow(timer);
        if (!now) return errno;
        timer.next=addTime(*now,timer.next);
    }
    return 0;
}

int ArmEabi::writeTimerSpec(const Timer& timer,std::uint32_t address,bool wide,std::uint64_t now) {
    const auto left=timer.next>now?timer.next-now:0;
    const std::array<std::uint64_t,4> words{timer.period/kSecond,timer.period%kSecond,left/kSecond,left%kSecond};
    if (!wide && (words[0]>INT32_MAX || words[2]>INT32_MAX)) return EOVERFLOW;
    return (wide?memory_.write(address,packWords<8>(words)):memory_.write(address,packWords<4>(words)))?0:EFAULT;
}

std::uint32_t ArmEabi::createPosixTimer(const std::array<std::uint32_t,16>& r) {
    const auto clock=static_cast<int>(r[0]);
    const auto cpu=resolveCpuClock(r[0]);
    if (!cpu && clock!=CLOCK_REALTIME && clock!=CLOCK_MONOTONIC && clock!=CLOCK_BOOTTIME && clock!=CLOCK_TAI) {
        if (clock==CLOCK_REALTIME_ALARM || clock==CLOCK_BOOTTIME_ALARM) return error(EPERM);
        return error(clock>=CLOCK_PROCESS_CPUTIME_ID && clock<=CLOCK_MONOTONIC_COARSE?EOPNOTSUPP:EINVAL);
    }
    if (posix_timers_.size()>=kTimerLimit) return error(EAGAIN);
    auto id=next_timer_id_;
    while (posix_timers_.contains(id)) id=(id+1)&INT32_MAX;
    PosixTimer event;
    event.time.cpu=cpu;
    event.time.clock=event.time.configured_clock=clock;
    if (r[1]) {
        // Linux ARM32 sigevent is 64 bytes. The LP32 payload is a single
        // word, followed by signo, notify and the optional thread ID.
        std::array<std::uint8_t,64> bytes{};
        if (!memory_.read(r[1],bytes)) return error(EFAULT);
        const auto words=std::bit_cast<std::array<std::uint32_t,16>>(bytes);
        const auto mode=words[2];
        if (mode!=SIGEV_NONE) {
            if (mode!=SIGEV_SIGNAL && mode!=SIGEV_THREAD && mode!=SIGEV_THREAD_ID) return error(EINVAL);
            if (!words[1] || words[1]>64) return error(EINVAL);
            if (mode==SIGEV_THREAD_ID) {
                if (!words[3] || !findThread(words[3])) return error(EINVAL);
                event.tid=words[3];
            }
            event.signal=words[1];
            event.value=words[0];
        }
    } else {
        event.signal=SIGALRM;
        event.value=id;
    }
    try { posix_timers_.emplace(id,event); }
    catch (const std::bad_alloc&) { return error(EAGAIN); }
    if (!memory_.write(r[2],std::bit_cast<std::array<std::uint8_t,4>>(id))) {
        posix_timers_.erase(id);
        return error(EFAULT);
    }
    next_timer_id_=(id+1)&INT32_MAX;
    return 0;
}

std::uint32_t ArmEabi::posixTimer(const std::array<std::uint32_t,16>& r) {
    const bool setting=r[7]==258 || r[7]==409;
    const bool wide=r[7]==408 || r[7]==409;
    const auto it=posix_timers_.find(r[0]);
    if (it==posix_timers_.end()) return error(EINVAL);
    auto& event=it->second;
    if (r[7]==260) return event.overrun;
    if (r[7]==261) {
        posix_timers_.erase(it);
        refreshTimers();
        return 0;
    }
    const auto output=setting?r[3]:r[1];
    auto previous=event.time;
    if (previous.cpu && previous.cpu->tid && !findThread(previous.cpu->tid)) {
        if (setting) return error(ESRCH);
        return error(writeTimerSpec(previous,output,wide,0));
    }
    std::uint64_t sampled=0;
    if (!setting || output) {
        const auto now=timerNow(previous);
        if (!now) return error(errno);
        sampled=*now;
        advanceTimer(previous,sampled);
    }
    if (setting) {
        auto replacement=event.time;
        if (int e=readTimerSpec(replacement,r[2],wide,r[1]&TIMER_ABSTIME)) return error(e);
        if (!replacement.next) replacement.period=0;
        // Linux 6.1 leaves an already queued notification readable after
        // disarm/delete. It must never rearm or charge a later generation.
        event.time=replacement;
        event.overrun=0;
        if (event.active()) {
            timers_active_=true;
            switch_requested_=true;
        } else refreshTimers();
    }
    if (!setting || output) return error(writeTimerSpec(previous,output,wide,sampled));
    return 0;
}

std::uint32_t ArmEabi::createTimer(std::uint32_t clock,std::uint32_t flags) {
    if (flags&~(TFD_CLOEXEC|TFD_NONBLOCK) ||
        (clock!=CLOCK_MONOTONIC && clock!=CLOCK_REALTIME && clock!=CLOCK_BOOTTIME)) return error(EINVAL);
    auto file=std::make_shared<OpenFile>(OpenFile{FileKind::Timer,(flags&TFD_NONBLOCK)|O_RDWR});
    file->timer.clock=file->timer.configured_clock=static_cast<int>(clock);
    file->path="anon_inode:[timerfd]";
    return installDescriptor(0,std::move(file),(flags&TFD_CLOEXEC)!=0);
}

std::uint32_t ArmEabi::updateTimer(const std::array<std::uint32_t,16>& r) {
    auto* desc=descriptor(r[0]);
    if (!desc) return error(EBADF);
    if (desc->file->kind!=FileKind::Timer) return error(EINVAL);
    auto& timer=desc->file->timer;
    const bool setting=r[7]==353 || r[7]==411;
    const bool wide=r[7]==410 || r[7]==411;
    const std::size_t width=wide?8:4;
    const auto output=r[setting?3:1];
    if ((!setting || output) && !memory_.access(output,4*width,Write)) return error(EFAULT);
    auto replacement=timer;
    if (setting) {
        if (r[1]&~TFD_TIMER_ABSTIME) return error(EINVAL);
        if (int e=readTimerSpec(replacement,r[2],wide,r[1]&TFD_TIMER_ABSTIME)) return error(e);
    }
    if (output) {
        const auto now=clockNanos(timer.clock);
        if (!now) return error(errno);
        advanceTimer(timer,*now);
        if (int e=writeTimerSpec(timer,output,wide,*now)) return error(e);
    }
    if (setting) {
        timer=replacement;
        ++desc->file->read_sequence;
    }
    return 0;
}

std::uint32_t ArmEabi::transferTimer(OpenFile& file,std::uint32_t address,std::uint32_t size) {
    if (size<8) return error(EINVAL);
    auto& timer=file.timer;
    const auto now=clockNanos(timer.clock);
    if (!now) return error(errno);
    advanceTimer(timer,*now);
    if (!timer.expirations) return error(EAGAIN);
    const auto count=timer.expirations;
    timer.expirations=0;
    ++file.read_sequence;
    return memory_.write(address,packWords<8>(std::array{count}))?8:error(EFAULT);
}
}
