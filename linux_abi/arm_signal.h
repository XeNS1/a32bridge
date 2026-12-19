#pragma once

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>

// ARM EABI layouts. The host's sigaction, siginfo_t and ucontext_t have a
// different layout. All addresses here belong to the guest address space.
namespace a32bridge::arm_signal {
static_assert(std::endian::native == std::endian::little);
constexpr std::uint32_t kSigInfo = 4, kRestorer = 0x04000000, kOnStack = 0x08000000;
constexpr std::uint32_t kRestart = 0x10000000, kNoDefer = 0x40000000, kResetHand = 0x80000000;
constexpr std::uint32_t kStackActive = 1, kStackDisabled = 2, kAutoDisarm = 0x80000000;
constexpr std::uint32_t kDefault = 0, kIgnore = 1;
constexpr std::uint32_t kThumb = 0x20;
constexpr std::uint32_t kVfpMagic = 0x56465001;
constexpr std::uint32_t kVfpBytes = 288;
constexpr std::uint64_t signalBit(unsigned number) { return std::uint64_t{1} << (number - 1); }
constexpr auto kUnmaskable = signalBit(9) | signalBit(19);

using Stack = std::array<std::uint32_t,3>;
using Info = std::array<std::uint32_t,32>;
// ARM32 sigcontext on an ARM64 kernel records a write in bit 11 of
// error_code. The instruction address is carried separately in arm_pc.
struct FaultContext {
    std::uint32_t address=0, error=0;
};
constexpr std::uint32_t kFaultWrite=1u<<11;
constexpr Info signalInfo(std::uint32_t number, bool directed, std::uint32_t pid, std::uint32_t uid) {
    // si_signo, si_errno, si_code (SI_TKILL or SI_USER), si_pid and si_uid.
    return {number, 0, directed ? static_cast<std::uint32_t>(-6) : 0, pid, uid};
}

inline bool onStack(const Stack& stack, std::uint32_t sp) {
    return sp > stack[0] && sp - stack[0] <= stack[2];
}

struct VfpState {
    std::uint32_t magic, size;
    std::array<std::uint32_t,64> registers;
    std::uint32_t fpscr, padding, fpexc, fpinst, fpinst2, reserved;
};

struct UserContext {
    std::uint32_t flags, link;
    Stack stack;
    std::uint32_t trap, error, oldmask;
    std::array<std::uint32_t,16> registers;
    std::uint32_t cpsr, fault;
    std::uint64_t mask;
    std::array<std::uint8_t,120> mask_padding;
    VfpState vfp;
    std::array<std::uint8_t,512-sizeof(VfpState)> register_padding;
};

struct SignalFrame {
    UserContext context;
    std::array<std::uint32_t,4> return_code;
};

struct RealTimeFrame {
    Info info;
    SignalFrame frame;
};

static_assert(sizeof(VfpState)==kVfpBytes);
static_assert(offsetof(UserContext, registers)==32 && offsetof(UserContext, mask)==104);
static_assert(offsetof(UserContext, vfp)==232 && sizeof(UserContext)==744);
static_assert(sizeof(SignalFrame)==760 && offsetof(RealTimeFrame, frame)==128 && sizeof(RealTimeFrame)==888);
}
