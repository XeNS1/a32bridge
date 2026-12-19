#include "arm_eabi.h"
#include "arm_wire.h"

#include <cerrno>
#include <ctime>
#include <sys/resource.h>
#include <sys/times.h>
#include <unistd.h>

namespace a32bridge {
namespace {
std::uint64_t micros(const timeval& time) {
    return static_cast<std::uint64_t>(time.tv_sec)*1000000+time.tv_usec;
}
}

std::optional<ArmEabi::CpuUsage> ArmEabi::CpuUsage::sample() {
    rusage usage{};
    timespec runtime{};
    if (::getrusage(RUSAGE_THREAD,&usage) || ::clock_gettime(CLOCK_THREAD_CPUTIME_ID,&runtime))
        return std::nullopt;
    return CpuUsage{{static_cast<std::uint64_t>(runtime.tv_sec)*1000000000+runtime.tv_nsec,
                     micros(usage.ru_utime),micros(usage.ru_stime),
                     static_cast<std::uint64_t>(usage.ru_minflt),static_cast<std::uint64_t>(usage.ru_majflt),
                     static_cast<std::uint64_t>(usage.ru_inblock),static_cast<std::uint64_t>(usage.ru_oublock),
                     static_cast<std::uint64_t>(usage.ru_nvcsw),static_cast<std::uint64_t>(usage.ru_nivcsw)}};
}

void ArmEabi::CpuUsage::accumulate(const CpuUsage& now,const CpuUsage& start) {
    for (std::size_t i=0;i<Count;++i)
        if (now.values[i]>start.values[i]) values[i]+=now.values[i]-start.values[i];
}

void ArmEabi::accountSwitch(std::size_t next) {
    // A single sample closes one slice and opens the next without a gap.
    // A timer-only quantum that resumes the same thread needs no sample.
    if (next==running_) return;
    const auto now=CpuUsage::sample();
    if (cpu_slice_ && now) currentThread().usage.accumulate(*now,*cpu_slice_);
    cpu_slice_=now;
    running_=next;
}

std::optional<ArmEabi::CpuClock> ArmEabi::resolveCpuClock(std::uint32_t clock) {
    if (clock==CLOCK_PROCESS_CPUTIME_ID) return CpuClock{CpuClock::Runtime,0};
    if (clock==CLOCK_THREAD_CPUTIME_ID) return CpuClock{CpuClock::Runtime,threadId()};
    // Linux encodes an inverted PID or TID in the upper 29 bits. Bit 2
    // selects per-thread clocks. Low bits 3 designate a different clock ABI.
    if (clock<=INT32_MAX || (clock&3)==3) return std::nullopt;
    const auto id=(~clock)>>3;
    const auto kind=static_cast<CpuClock::Kind>(clock&3);
    if (clock&4) {
        if (const auto* thread=findThread(id)) return CpuClock{kind,thread->tid};
        return std::nullopt;
    }
    if (id && id!=process_id_) return std::nullopt;
    return CpuClock{kind,0};
}

std::optional<ArmEabi::CpuUsage> ArmEabi::cpuUsage(std::uint32_t tid,const CpuUsage& sample) {
    CpuUsage result;
    if (!tid) {
        if (!cpu_origin_) return std::nullopt;
        result.accumulate(sample,*cpu_origin_);
    } else {
        const auto* thread=findThread(tid);
        if (!thread) return std::nullopt;
        result=thread->usage;
        if (thread==&currentThread()) {
            if (!cpu_slice_) return std::nullopt;
            result.accumulate(sample,*cpu_slice_);
        }
    }
    return result;
}

std::optional<std::uint64_t> ArmEabi::cpuNanos(CpuClock clock,const CpuUsage& sample) {
    const auto usage=cpuUsage(clock.tid,sample);
    if (!usage) return std::nullopt;
    const auto& values=usage->values;
    if (clock.kind==CpuClock::Runtime) return values[CpuUsage::RuntimeNs];
    const auto micros=values[CpuUsage::UserUs]+(clock.kind==CpuClock::Profile?values[CpuUsage::SystemUs]:0);
    return micros*1000;
}

std::uint32_t ArmEabi::resourceUsage(std::int32_t who,std::uint32_t address) {
    if (who!=RUSAGE_SELF && who!=RUSAGE_THREAD && who!=RUSAGE_CHILDREN) return error(EINVAL);
    // ARM EABI uses two timeval32 pairs followed by fourteen 32-bit longs.
    // Guest threads share an address space and are not waitable children.
    std::array<std::uint64_t,18> words{};
    if (who!=RUSAGE_CHILDREN) {
        const auto sample=CpuUsage::sample();
        if (!sample) return error(errno);
        const auto usage=cpuUsage(who==RUSAGE_THREAD?threadId():0,*sample);
        if (!usage) return error(EIO);
        const auto& counters=usage->values;
        words[0]=counters[CpuUsage::UserUs]/1000000;
        words[1]=counters[CpuUsage::UserUs]%1000000;
        words[2]=counters[CpuUsage::SystemUs]/1000000;
        words[3]=counters[CpuUsage::SystemUs]%1000000;
        // Each mapped guest page has its own allocated Page node. Use the
        // guest high-water mark, excluding the host VM and JIT code cache.
        words[4]=memory_.peakMappedBytes()/1024;
        words[8]=counters[CpuUsage::MinorFaults];
        words[9]=counters[CpuUsage::MajorFaults];
        words[11]=counters[CpuUsage::InputBlocks];
        words[12]=counters[CpuUsage::OutputBlocks];
        words[16]=counters[CpuUsage::Voluntary];
        words[17]=counters[CpuUsage::Involuntary];
    }
    return memory_.write(address,arm_wire::packWords<4>(words))?0:error(EFAULT);
}

std::uint32_t ArmEabi::processTimes(std::uint32_t address) {
    // Use Linux's elapsed tick epoch. Only the two CPU fields are guest
    // relative. A null tms pointer is valid on Linux.
    const auto elapsed=::times(nullptr);
    if (elapsed==static_cast<clock_t>(-1)) return error(errno);
    if (address) {
        const auto sample=CpuUsage::sample();
        if (!sample) return error(errno);
        const auto usage=cpuUsage(0,*sample);
        if (!usage) return error(EIO);
        const long hz=::sysconf(_SC_CLK_TCK);
        if (hz<=0) return error(EIO);
        const auto ticks=[hz](std::uint64_t us) {
            return (us/1000000)*hz+(us%1000000)*hz/1000000;
        };
        const std::array<std::uint64_t,4> words{ticks(usage->values[CpuUsage::UserUs]),
            ticks(usage->values[CpuUsage::SystemUs]),0,0};
        if (!memory_.write(address,arm_wire::packWords<4>(words))) return error(EFAULT);
    }
    return static_cast<std::uint32_t>(elapsed);
}
}
