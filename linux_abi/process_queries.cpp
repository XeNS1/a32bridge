#include "arm_eabi.h"
#include "arm_wire.h"
#include "elf32.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <ctime>
#include <linux/membarrier.h>
#include <linux/sched.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <utility>

namespace a32bridge {
namespace {
constexpr std::size_t kUtsFieldSize=65;
constexpr std::uint32_t kMaxRandomRead=4096;

using arm_wire::packWords;

int writeTime(GuestMemory& memory,std::uint32_t address,std::int64_t seconds,std::int64_t fraction,bool wide) {
    const std::array<std::uint64_t,2> fields{static_cast<std::uint64_t>(seconds),static_cast<std::uint64_t>(fraction)};
    if (wide) return memory.write(address,packWords<8>(fields))?0:EFAULT;
    if (!std::in_range<std::int32_t>(seconds)) return EOVERFLOW;
    return memory.write(address,packWords<4>(fields))?0:EFAULT;
}
}

std::uint32_t ArmEabi::queryClock(const std::array<std::uint32_t,16>& r) {
    const bool resolution=r[7]==264 || r[7]==406;
    const bool wide=r[7]>=403;
    const auto cpu=resolveCpuClock(r[0]);
    if (!cpu && r[0]>CLOCK_BOOTTIME_ALARM && r[0]!=CLOCK_TAI) return error(EINVAL);
    if ((!resolution || r[1]) && !memory_.access(r[1],wide?16:8,Write)) return error(EFAULT);
    if (cpu && !resolution) {
        const auto sample=CpuUsage::sample();
        if (!sample) return error(errno);
        const auto now=cpuNanos(*cpu,*sample);
        if (!now) return error(EIO);
        return error(writeTime(memory_,r[1],*now/1000000000,*now%1000000000,wide));
    }
    // Resolution is a property of the clock kind. Always ask about this
    // executor, never pass a guest-encoded TID through to the host.
    const auto id=cpu?static_cast<clockid_t>(-4+cpu->kind):static_cast<clockid_t>(r[0]);
    timespec time{};
    if (resolution ? ::clock_getres(id,&time) : ::clock_gettime(id,&time)) return error(errno);
    return r[1]?error(writeTime(memory_,r[1],time.tv_sec,time.tv_nsec,wide)):0;
}

std::optional<std::uint32_t> ArmEabi::processControl(const std::array<std::uint32_t,16>& r) {
    switch (r[0]) {
    case PR_GET_DUMPABLE:return dumpable_;
    case PR_SET_DUMPABLE:
        if (r[1]>1) return error(EINVAL);
        dumpable_=r[1];
        return 0;
    case PR_GET_NAME:
        return memory_.write(r[1],currentThread().name)?0:error(EFAULT);
    case PR_SET_VMA:return nameMemory(r);
    case PR_SET_NAME: {
        std::array<std::uint8_t,16> name{};
        for (std::size_t i=0;i+1<name.size();++i) {
            const auto address=std::uint64_t{r[1]}+i;
            if (address>UINT32_MAX || !memory_.read(static_cast<std::uint32_t>(address),std::span{name}.subspan(i,1)))
                return error(EFAULT);
            if (!name[i]) break;
        }
        currentThread().name=name;
        return 0;
    }
    default:return std::nullopt;
    }
}

std::optional<std::uint32_t> ArmEabi::resourceLimit(const std::array<std::uint32_t,16>& r) {
    const bool wide=r[7]==369;
    if (wide && r[0] && r[0]!=process_id_) return error(ESRCH);
    if (wide && r[2]) return std::nullopt;
    const auto resource=r[wide?1:0];
    if (resource>INT32_MAX) return error(EINVAL);
    std::uint64_t soft=0,hard=0;
    switch (resource) {
    case RLIMIT_NOFILE:soft=hard=descriptors_.size();break;
    case RLIMIT_STACK:soft=hard=guestStackSize(memory_);break;
    case RLIMIT_AS:case RLIMIT_DATA:soft=hard=memory_.byteLimit();break;
    case RLIMIT_CORE:break;
    default: {
        rlimit limit{};
        if (::getrlimit(static_cast<int>(resource),&limit)) return error(errno);
        soft=limit.rlim_cur==RLIM_INFINITY?UINT64_MAX:limit.rlim_cur;
        hard=limit.rlim_max==RLIM_INFINITY?UINT64_MAX:limit.rlim_max;
        break;
    }
    }
    const auto address=r[wide?3:1];
    if (wide) return !address || memory_.write(address,packWords<8>(std::array{soft,hard}))?0:error(EFAULT);
    const std::array<std::uint64_t,2> narrow{std::min<std::uint64_t>(soft,UINT32_MAX),
                                             std::min<std::uint64_t>(hard,UINT32_MAX)};
    return memory_.write(address,packWords<4>(narrow))?0:error(EFAULT);
}

std::uint32_t ArmEabi::affinity(const std::array<std::uint32_t,16>& r) {
    const bool set=r[7]==241;
    auto* selected=findThread(r[0]);
    if (!selected) return error(ESRCH);
    if (!r[1] || (!set && r[1]%4)) return error(EINVAL);
    auto permitted=available_cpus_;
    auto width=affinity_width_;
    if (!width) {
        cpu_set_t mask{};
        static_assert(CPU_SETSIZE<=CpuMask{}.size()*8);
        if (::sched_getaffinity(0,sizeof(mask),&mask)) return error(errno);
        for (std::size_t cpu=0;cpu<CPU_SETSIZE;++cpu) {
            if (!CPU_ISSET(cpu,&mask)) continue;
            permitted[cpu/8]|=1u<<(cpu%8);
            width=cpu/32*4+4; // ARM32 unsigned long
        }
        if (!width) return error(EINVAL);
    }
    if (!set) {
        if (r[1]<width) return error(EINVAL);
        const auto& mask=affinity_width_?selected->allowed:permitted;
        return memory_.write(r[2],std::span{mask}.first(width))?static_cast<std::uint32_t>(width):error(EFAULT);
    }
    CpuMask requested{};
    if (!memory_.read(r[2],std::span{requested}.first(std::min<std::size_t>(r[1],width)))) return error(EFAULT);
    bool any=false;
    for (std::size_t i=0;i<width;++i) {
        requested[i]&=permitted[i];
        if (requested[i]) any=true;
    }
    if (!any) return error(EINVAL);
    const bool initial=!affinity_width_;
    if (initial) {
        available_cpus_=permitted;
        affinity_width_=width;
        for (auto& thread:threads_) {
            if (thread.status==ThreadStatus::Free) continue;
            thread.cpu=permitted.size()*8;
            thread.allowed=permitted;
        }
    }
    selected->allowed=requested;
    placeThread(*selected);
    if (initial) for (auto& thread:threads_) {
        if (thread.status!=ThreadStatus::Free && &thread!=selected) placeThread(thread);
    }
    return 0;
}

// The host executor's priority is never changed. Guest nice values weight
// the round-robin slices and follow clone, getpriority and sched_getattr.
std::uint32_t ArmEabi::priority(const std::array<std::uint32_t,16>& r) {
    Thread* selected=nullptr;
    switch (r[0]) {
    case PRIO_PROCESS:
        selected=findThread(r[1]);
        if (!selected) return error(ESRCH);
        break;
    case PRIO_PGRP:
        if (r[1] && r[1]!=static_cast<std::uint32_t>(::getpgrp())) return error(ESRCH);
        break;
    case PRIO_USER:
        if (r[1] && r[1]!=::getuid()) return error(ESRCH);
        break;
    default:return error(EINVAL);
    }
    const bool set=r[7]==97;
    const auto requested=std::clamp(static_cast<std::int32_t>(r[2]),-20,19);
    rlimit limit{};
    if (set && ::getrlimit(RLIMIT_NICE,&limit)) return error(errno);
    std::uint32_t result=0;
    for (auto& thread:threads_) {
        if (thread.status==ThreadStatus::Free || (selected && &thread!=selected)) continue;
        if (!set) {
            result=std::max(result,static_cast<std::uint32_t>(20-thread.nice));
            continue;
        }
        if (requested<thread.nice && rlim_t(20-requested)>limit.rlim_cur) {
            result=error(EACCES);
            continue;
        }
        updateNice(thread,requested);
    }
    return result;
}

void ArmEabi::updateNice(Thread& thread,int requested) {
    thread.nice=requested;
    auto slice=defaultQuantum;
    // Approximately 1.25x CPU share per nice step. Idle tasks receive
    // the minimum slice under contention, irrespective of their nice.
    for (int i=executor_nice_;i<requested;++i) slice=std::max(64u,(slice*4+2)/5);
    for (int i=executor_nice_;i>requested;--i) slice=std::min(4*defaultQuantum,(slice*5+2)/4);
    thread.quantum=(thread.policy&~SCHED_RESET_ON_FORK)==SCHED_IDLE?64u:
                   thread.rt_priority?defaultQuantum:slice;
}

std::uint32_t ArmEabi::setScheduler(const std::array<std::uint32_t,16>& r) {
    const bool change_policy=r[7]==156;
    const auto address=r[change_policy?2:1];
    if (r[0]>INT32_MAX || !address || (change_policy && r[1]>INT32_MAX)) return error(EINVAL);
    std::array<std::uint8_t,4> bytes{};
    if (!memory_.read(address,bytes)) return error(EFAULT);
    auto* thread=findThread(r[0]);
    if (!thread) return error(ESRCH);
    const auto requested=change_policy?r[1]:thread->policy;
    const auto policy=requested&~SCHED_RESET_ON_FORK;
    const auto previous=thread->policy&~SCHED_RESET_ON_FORK;
    const auto priority=arm_wire::unpackWord(bytes);
    const bool realtime=policy==SCHED_FIFO || policy==SCHED_RR;
    if (!realtime && policy!=SCHED_OTHER && policy!=SCHED_BATCH && policy!=SCHED_IDLE)
        return error(EINVAL);
    if (priority>99 || (priority!=0)!=realtime) return error(EINVAL);
    if ((thread->policy&SCHED_RESET_ON_FORK) && !(requested&SCHED_RESET_ON_FORK)) return error(EPERM);
    if (previous==SCHED_IDLE && policy!=SCHED_IDLE) {
        rlimit limit{};
        if (::getrlimit(RLIMIT_NICE,&limit)) return error(errno);
        if (rlim_t(20-thread->nice)>limit.rlim_cur) return error(EPERM);
    }
    if (realtime) {
        rlimit limit{};
        if (::getrlimit(RLIMIT_RTPRIO,&limit)) return error(errno);
        if ((!limit.rlim_cur && previous!=policy) ||
            (priority>thread->rt_priority && priority>limit.rlim_cur)) return error(EPERM);
    }
    if (thread->rt_priority) --realtime_threads_;
    thread->policy=requested;
    thread->rt_priority=static_cast<std::uint32_t>(priority);
    if (thread->rt_priority) ++realtime_threads_;
    updateNice(*thread,thread->nice);
    if (hasPeer() && realtime_threads_) switch_requested_=true;
    return 0;
}

std::optional<std::uint32_t> ArmEabi::processSyscall(const std::array<std::uint32_t,16>& r) {
    const auto number=r[7];
    switch (number) {
    case 20:return process_id_;
    case 43:return processTimes(r[0]);
    case 77:return resourceUsage(static_cast<std::int32_t>(r[0]),r[1]);
    case 96:case 97:return priority(r);
    case 37:
        if (!r[0] || r[0]>INT32_MAX) return std::nullopt;
        if (r[0]!=process_id_) return error(ESRCH);
        return sendSignal(0,r[1],true);
    case 60:return std::exchange(creation_mask_,r[0]&0777);
    case 64:return static_cast<std::uint32_t>(::getppid());
    case 104:case 105:return intervalTimer(r);
    case 199:return ::getuid();
    case 200:return ::getgid();
    case 201:return ::geteuid();
    case 202:return ::getegid();
    case 224:return threadId();
    case 256:currentThread().clear_tid=r[0];return threadId();
    case 257:return createPosixTimer(r);
    case 258:case 259:case 260:case 261:case 408:case 409:return posixTimer(r);
    case 154:case 156:return setScheduler(r);
    case 155:case 157:case 161:case 423: {
        if (r[0]>INT32_MAX || (number==155 && !r[1])) return error(EINVAL);
        const auto* thread=findThread(r[0]);
        if (!thread) return error(ESRCH);
        if (number==155) {
            const std::array<std::uint64_t,1> word{thread->rt_priority};
            return memory_.write(r[1],packWords<4>(word))?0:error(EFAULT);
        }
        if (number==157) return thread->policy;
        timespec interval{};
        if ((thread->policy&~SCHED_RESET_ON_FORK)!=SCHED_FIFO && ::sched_rr_get_interval(0,&interval))
            return error(errno);
        return error(writeTime(memory_,r[1],interval.tv_sec,interval.tv_nsec,number==423));
    }
    case 158:yielded_=hasPeer();switch_requested_|=yielded_;return 0;
    case 159:case 160: {
        const int priority=number==159?::sched_get_priority_max(static_cast<int>(r[0])):
                                        ::sched_get_priority_min(static_cast<int>(r[0]));
        return priority<0?error(errno):static_cast<std::uint32_t>(priority);
    }
    case 162:case 265:case 407:return sleep(r);
    case 172:return processControl(r);
    case 238:
        if (!r[0] || r[0]>INT32_MAX) return error(EINVAL);
        return sendSignal(r[0],r[1],false);
    case 240:case 422:return futex(r);
    case 241:case 242:return affinity(r);
    case 268:
        if (!r[0] || !r[1] || r[0]>INT32_MAX || r[1]>INT32_MAX) return error(EINVAL);
        if (r[0]!=process_id_) return error(ESRCH);
        return sendSignal(r[1],r[2],false);
    case 338:
        if (r[1]!=12) return error(EINVAL);
        currentThread().robust_list=r[0];
        return 0;
    case 339:return getRobustList(r[0],r[1],r[2]);
    case 345: { // getcpu has two independently optional, 32-bit outputs.
        unsigned cpu=0,node=0;
        if (::syscall(SYS_getcpu,&cpu,&node,nullptr)<0) return error(errno);
        if (affinity_width_) cpu=currentThread().cpu;
        const auto put=[&](std::uint32_t address,unsigned value) {
            return !address || memory_.write(address,packWords<4>(std::array<std::uint64_t,1>{value}));
        };
        const bool cpu_ok=put(r[0],cpu);
        return put(r[1],node) && cpu_ok?0:error(EFAULT);
    }
    case 381: {
        // Both ARM ABIs use identical fixed-width sched_attr fields. Let
        // the kernel truncate version 1 to the requested prefix, including
        // intermediate lengths, without ever passing a guest pointer.
        constexpr unsigned v0=48,v1=56;
        if (r[0]>INT32_MAX || !r[1] || r[2]<v0 || r[2]>kGuestPageSize || r[3]) return error(EINVAL);
        const auto* thread=findThread(r[0]);
        if (!thread) return error(ESRCH);
        alignas(8) std::array<std::uint8_t,v1> attr{};
        const auto length=std::min(r[2],v1);
        if (::syscall(SYS_sched_getattr,0,attr.data(),length,0)<0) return error(errno);
        const auto returned=arm_wire::unpackWord(std::span{attr}.first(4));
        if (returned<v0 || returned>length) return error(EIO);
        const auto policy=packWords<4>(std::array<std::uint64_t,1>{thread->policy&~SCHED_RESET_ON_FORK});
        std::copy(policy.begin(),policy.end(),attr.begin()+4);
        attr[8]=static_cast<std::uint8_t>((attr[8]&~1u)|((thread->policy&SCHED_RESET_ON_FORK)?1u:0u));
        const auto params=packWords<4>(std::array<std::uint64_t,2>{
            static_cast<std::uint32_t>(thread->nice),thread->rt_priority});
        std::copy(params.begin(),params.end(),attr.begin()+16);
        return memory_.write(r[1],std::span{attr}.first(returned))?0:error(EFAULT);
    }
    case 191:case 369:return resourceLimit(r);
    case 389: { // A private barrier covers the one host executor used by all guest threads.
        if (r[1]) return error(EINVAL);
        switch (r[0]) {
        case MEMBARRIER_CMD_QUERY:return MEMBARRIER_CMD_PRIVATE_EXPEDITED|MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED;
        case MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED:barrier_registered_=true;return 0;
        case MEMBARRIER_CMD_PRIVATE_EXPEDITED:
            if (!barrier_registered_) return error(EPERM);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            return 0;
        default:return error(EINVAL);
        }
    }
    case 136: { // personality
        const auto previous=personality_;
        if (r[0]==UINT32_MAX) return previous;
        if (r[0]!=0 && r[0]!=8) return error(EINVAL); // PER_LINUX / PER_LINUX32
        personality_=r[0];
        return previous;
    }
    case 67:case 174:return signalAction(r);
    case 29:case 72:case 179:return suspendSignal(r);
    case 126:case 175:return signalMask(r);
    case 73:return pendingSignals(r[0],4);
    case 176:return pendingSignals(r[0],r[1]);
    case 177:case 421:return waitSignal(r);
    case 178:case 363:return queueSignal(r);
    case 186:return signalStack(r);
    case 209:case 211: { // getresuid32 / getresgid32
        for (std::size_t i=0;i<3;++i)
            if (!memory_.access(r[i],4,Write)) return error(EFAULT);
        std::array<std::uint32_t,3> ids{};
        const auto status=number==209 ? ::getresuid(&ids[0],&ids[1],&ids[2])
                                      : ::getresgid(&ids[0],&ids[1],&ids[2]);
        if (status) return error(errno);
        for (std::size_t i=0;i<ids.size();++i)
            memory_.write(r[i],packWords<4>(std::array<std::uint64_t,1>{ids[i]}));
        return 0;
    }
    case 78: { // ARM EABI timeval32 followed by the optional Linux timezone.
        if ((r[0] && !memory_.access(r[0],8,Write)) || (r[1] && !memory_.access(r[1],8,Write)))
            return error(EFAULT);
        timeval time{};
        struct timezone zone{};
        if (::gettimeofday(&time,r[1]?&zone:nullptr)) return error(errno);
        if (r[0]) {
            if (const auto failure=writeTime(memory_,r[0],time.tv_sec,time.tv_usec,false)) return error(failure);
        }
        const std::array<std::uint64_t,2> fields{static_cast<std::uint64_t>(zone.tz_minuteswest),
                                                 static_cast<std::uint64_t>(zone.tz_dsttime)};
        if (r[1]) memory_.write(r[1],packWords<4>(fields));
        return 0;
    }
    case 263:case 264:case 403:case 406:return queryClock(r);
    case 122: { // new_utsname in ARM UAPI: six 65-byte fields.
        std::array<std::uint8_t,6*kUtsFieldSize> bytes{};
        if (!memory_.access(r[0],bytes.size(),Write)) return error(EFAULT);
        utsname host{};
        if (::uname(&host)) return error(errno);
        const std::array<std::string_view,6> fields{host.sysname,host.nodename,host.release,host.version,"armv7l",host.domainname};
        for (std::size_t i=0;i<fields.size();++i)
            std::copy_n(fields[i].begin(),std::min(fields[i].size(),kUtsFieldSize-1),bytes.begin()+i*kUtsFieldSize);
        return memory_.write(r[0],bytes)?0:error(EFAULT);
    }
    case 384: { // getrandom
        constexpr unsigned accepted_flags=GRND_NONBLOCK|GRND_RANDOM;
        if (r[2]&~accepted_flags) return error(EINVAL);
        const auto size=std::min(r[1],kMaxRandomRead);
        if (!size) return 0;
        if (!memory_.access(r[0],size,Write)) return error(EFAULT);
        std::array<std::uint8_t,kMaxRandomRead> bytes{};
        const auto count=::getrandom(bytes.data(),size,r[2]);
        if (count<0) return error(errno);
        return memory_.write(r[0],std::span{bytes}.first(count))?static_cast<std::uint32_t>(count):error(EFAULT);
    }
    default:return std::nullopt;
    }
}
}
