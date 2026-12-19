#include "arm_eabi.h"
#include "arm_signal.h"

#include <bit>
#include <stdexcept>

namespace a32bridge {
namespace {
using namespace arm_signal;

// ARM signal return sequences in a guest RX mapping for guests without
// SA_RESTORER. Thumb functions may BX back into ARM state.
constexpr std::array<std::uint32_t,4> kReturnCode{
    0xe3a07077,0xef000000, // mov r7, #__NR_sigreturn; svc #0
    0xe3a070ad,0xef000000, // mov r7, #__NR_rt_sigreturn; svc #0
};
constexpr std::uint32_t kConditionFlags=0xf8000000;
constexpr std::uint32_t kItState=0x0600fc00;
constexpr std::uint32_t kUserPsr=kConditionFlags|kItState|0x000f0000|kThumb|0x10;
constexpr std::uint32_t kLegacyFlags=0x5ac3c35a;

bool executable(const GuestMemory& memory,std::uint32_t pc,bool thumb) {
    const auto width=thumb?2u:4u;
    return !(pc%width) && memory.access(pc,width,Read|Execute);
}
}

bool ArmEabi::prepareSignalReturnPage() {
    if (signal_return_page_) return true;
    // Above the ELF stack and outside the guest's mmap arena.
    std::uint32_t page=0x7fff0000;
    while (memory_.access(page,kGuestPageSize,0)) page-=kGuestPageSize;
    try {
        const auto label=std::make_shared<const GuestMemory::MappingLabel>(
            GuestMemory::MappingLabel{"[sigpage]"});
        memory_.map(page,kGuestPageSize,Read|Execute);
        memory_.initialize(page,std::bit_cast<std::array<std::uint8_t,16>>(kReturnCode));
        memory_.labelRange(page,kGuestPageSize,label,0);
        signal_return_page_=page;
        return true;
    } catch (const std::bad_alloc&) { return false; }
      catch (const std::invalid_argument&) { return false; }
}

bool ArmEabi::buildSignalFrame(Thread& thread,const SignalAction& action,const Info& info,FaultContext fault) {
    auto& cpu=thread.context;
    const bool detailed=action.flags&kSigInfo;
    const bool thumb=action.handler&1;
    const auto entry=action.handler&~1u;
    const auto restorer=(action.flags&kRestorer)?action.restorer:signal_return_page_+(detailed?8:0);
    if (!executable(memory_,entry,thumb)) {
        signal_fault_address=entry;
        return false;
    }
    const auto& stack=thread.signal_stack;
    const auto sp=cpu.registers[13];
    const bool active=onStack(stack,sp) && !(stack[1]&kAutoDisarm);
    const bool use_alt=(action.flags&kOnStack) && !active && !(stack[1]&kStackDisabled);
    const std::uint64_t top=use_alt?std::uint64_t{stack[0]}+stack[2]:sp;
    const auto size=detailed?sizeof(RealTimeFrame):sizeof(SignalFrame);
    const auto base=static_cast<std::uint32_t>((top-size)&~std::uint64_t{7});
    if (top<size || ((active || use_alt) && base<stack[0])) {
        signal_fault_address=sp;
        return false;
    }

    RealTimeFrame image{};
    if (detailed) image.info=info;
    auto& saved=image.frame.context;
    saved.flags=detailed?0:kLegacyFlags;
    saved.stack=stack;
    if (active) saved.stack[1]|=kStackActive;
    saved.mask=thread.signal_mask;
    saved.oldmask=static_cast<std::uint32_t>(saved.mask);
    saved.registers=cpu.registers;
    saved.cpsr=cpu.cpsr;
    saved.fault=fault.address;
    saved.error=fault.error;
    saved.vfp.magic=kVfpMagic;
    saved.vfp.size=kVfpBytes;
    saved.vfp.registers=cpu.vector_registers;
    saved.vfp.fpscr=cpu.fpscr;
    saved.vfp.fpexc=1u<<30;
    if (!(action.flags&kRestorer)) {
        image.frame.return_code[0]=kReturnCode[detailed?2:0];
        image.frame.return_code[1]=kReturnCode[detailed?3:1];
    }
    const auto bytes=std::bit_cast<std::array<std::uint8_t,sizeof(image)>>(image);
    if (!memory_.write(base,std::span{bytes}.last(size))) {
        signal_fault_address=base;
        return false;
    }

    if (stack[1]&kAutoDisarm) thread.signal_stack={0,kStackDisabled,0};
    cpu.registers[0]=info[0];
    if (detailed) {
        cpu.registers[1]=base;
        cpu.registers[2]=base+sizeof(Info);
    }
    cpu.registers[13]=base;
    cpu.registers[14]=restorer;
    cpu.registers[15]=entry;
    cpu.cpsr=(cpu.cpsr&~(kConditionFlags|kItState|kThumb))|(thumb?kThumb:0);
    return true;
}

bool ArmEabi::restoreSignalFrame(Thread& thread) {
    auto& cpu=thread.context;
    const auto sp=cpu.registers[13];
    const bool detailed=cpu.registers[7]==173;
    const auto size=detailed?sizeof(RealTimeFrame):sizeof(SignalFrame);
    std::array<std::uint8_t,sizeof(RealTimeFrame)> bytes{};
    signal_fault_address=sp;
    if (sp%8 || !memory_.read(sp,std::span{bytes}.last(size))) return false;
    const auto image=std::bit_cast<RealTimeFrame>(bytes);
    const auto& saved=image.frame.context;
    const bool thumb=saved.cpsr&kThumb;
    if ((saved.cpsr&~kUserPsr) || !(saved.cpsr&0x10) || (!thumb && (saved.cpsr&kItState)) ||
        saved.vfp.magic!=kVfpMagic || saved.vfp.size!=kVfpBytes) return false;
    if (!executable(memory_,saved.registers[15],thumb)) {
        signal_fault_address=saved.registers[15];
        return false;
    }
    auto stack=thread.signal_stack;
    if (detailed || (saved.stack[1]&kAutoDisarm)) {
        stack=saved.stack;
        stack[1]&=~kStackActive;
        if (stack[1]==kStackDisabled) stack={0,kStackDisabled,0};
        else if ((stack[1]&~kAutoDisarm) || stack[2]<2048 ||
                 std::uint64_t{stack[0]}+stack[2]>(std::uint64_t{1}<<32)) return false;
    }
    // Commit only after checking the entire frame. TLS belongs to the thread
    // and is not part of Linux's ARM signal context.
    thread.signal_stack=stack;
    thread.signal_mask=saved.mask&~kUnmaskable;
    cpu.registers=saved.registers;
    cpu.cpsr=saved.cpsr;
    cpu.vector_registers=saved.vfp.registers;
    cpu.fpscr=saved.vfp.fpscr;
    signal_fault_address=0;
    return true;
}
}
