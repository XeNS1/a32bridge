#include "arm_eabi.h"
#include <algorithm>
#include <cerrno>
#include <linux/falloc.h>
#include <linux/prctl.h>
#include <new>
#include <optional>
#include <stdexcept>
#include <sys/mman.h>

namespace a32bridge {
namespace {
constexpr std::uint32_t kMapShared=0x01,kMapPrivate=0x02,kMapFixed=0x10,kMapAnonymous=0x20,kMapNoReserve=0x4000;
constexpr std::uint32_t kMapFixedNoReplace=0x100000;
constexpr std::uint32_t kRemapDontUnmap=4; // MREMAP_DONTUNMAP in Linux UAPI

constexpr std::uint64_t roundToPage(std::uint64_t size) {
    return (size+kGuestPageSize-1)&~std::uint64_t{kGuestPageSize-1};
}
std::optional<std::uint8_t> pagePermissions(std::uint32_t protection) {
    if (protection&~7u || (protection&6u)==6u) return std::nullopt;
    if (protection&4u) return Read|Execute;
    if (protection&2) return Read|Write;
    return protection ? Read : 0;
}
}

std::uint32_t ArmEabi::programBreak(std::uint32_t requested) {
    if (!initial_break_ || requested<initial_break_ || requested-initial_break_>kHeapSize) return break_;
    const auto previous=roundToPage(break_), next=roundToPage(requested);
    if (next>previous) {
        try {
            static const auto heap=std::make_shared<const GuestMemory::MappingLabel>(
                GuestMemory::MappingLabel{"[heap]"});
            const auto address=static_cast<std::uint32_t>(previous);
            const auto length=static_cast<std::uint32_t>(next-previous);
            memory_.map(address,length,Read|Write);
            memory_.labelRange(address,length,heap);
        } catch (const std::invalid_argument&) { return break_; }
          catch (const std::bad_alloc&) { return break_; }
    } else {
        for (auto page=next;page<previous;page+=kGuestPageSize) memory_.unmapPage(static_cast<std::uint32_t>(page));
    }
    break_=requested;
    return break_;
}

bool ArmEabi::inMappingArea(std::uint32_t address,std::uint64_t length) const {
    return address>=mappingBase() && address%kGuestPageSize==0 && length &&
           std::uint64_t{address}+length<=mappingBase()+memory_.byteLimit();
}

std::size_t ArmEabi::mappingPageIndex(std::uint32_t address) const {
    return (address-mappingBase())/kGuestPageSize;
}

bool ArmEabi::availableMappingPage(std::uint32_t address) const {
    const bool reserved_heap=initial_break_ && address>=initial_break_ && address-initial_break_<kHeapSize;
    return !reserved_heap && !mapped_pages_.test(mappingPageIndex(address)) && !memory_.access(address,kGuestPageSize,0);
}

std::uint32_t ArmEabi::findMappingArea(std::uint32_t length) const {
    std::uint32_t free_bytes=0;
    for (auto page=mappingBase();page<mappingBase()+memory_.byteLimit();page+=kGuestPageSize) {
        free_bytes=availableMappingPage(page)?free_bytes+kGuestPageSize:0;
        if (free_bytes==length) return page+kGuestPageSize-free_bytes;
    }
    return 0;
}

bool ArmEabi::isBeyondFileEnd(std::uint32_t address,std::size_t size) const {
    const auto end=std::uint64_t{address}+size;
    for (auto page=std::uint64_t{address}&~std::uint64_t{kGuestPageSize-1};page<end;page+=kGuestPageSize) {
        if (page>=mappingBase() && page<mappingBase()+memory_.byteLimit() &&
            memory_.beyondEnd(static_cast<std::uint32_t>(page))) return true;
    }
    return false;
}

std::uint32_t ArmEabi::mapMemory(const std::array<std::uint32_t,16>& r) {
    const auto permissions=pagePermissions(r[2]);
    const auto flags=r[3];
    const bool replace=flags&kMapFixed,noreplace=flags&kMapFixedNoReplace;
    const bool fixed=replace || noreplace;
    const bool anonymous=flags&kMapAnonymous;
    const bool shared=flags&kMapShared;
    if (!r[1] || !permissions || (replace && noreplace) || shared==bool(flags&kMapPrivate) ||
        (flags&~(kMapFixed|kMapFixedNoReplace|kMapAnonymous|kMapPrivate|kMapShared|kMapNoReserve)))
        return error(EINVAL);
    const auto length=roundToPage(r[1]);
    if (length>memory_.byteLimit()) return error(ENOMEM);
    std::span<const std::uint8_t> data;
    std::shared_ptr<const GuestMemory::MappingLabel> backing;
    std::uint64_t file_offset=0;
    bool shared_zero=false,may_write_zero=true;
    if (anonymous) {
        if (r[5]) return error(EINVAL);
        shared_zero=shared;
    } else {
        const auto* desc=descriptor(r[4]);
        if (!desc) return error(EBADF);
        const auto& file=*desc->file;
        if (file.flags&010000000u) return error(EBADF); // O_PATH cannot be used for mmap.
        if ((file.flags&3u)==1u) return error(EACCES);
        if (file.memory_file) {
            if (*permissions&Execute) return error(EACCES);
            if (shared && (*permissions&Write) && !(file.flags&kAccessMode)) return error(EACCES);
            if (shared && !file.memory_file->mayMapShared(*permissions&Write)) return error(EPERM);
            file_offset=std::uint64_t{r[5]}*kGuestPageSize;
            const bool may_write=!shared || ((file.flags&kAccessMode) && file.memory_file->mayMapShared(true));
            if (shared && may_write && file.named && storage_) {
                file.memory_file->mapped_for_write_=true;
                stored_mapping_=true;
            }
            try {
                backing=std::make_shared<const GuestMemory::MappingLabel>(
                    GuestMemory::MappingLabel{std::string{file.displayPath()},file.inode,true,file.memory_file,shared,may_write});
            } catch (const std::bad_alloc&) { return error(ENOMEM); }
        } else if (file.kind==FileKind::Regular) {
            if (shared && (*permissions&Write)) return error(EACCES);
            file_offset=std::uint64_t{r[5]}*kGuestPageSize;
            if (file_offset<file.data.size())
                data=file.data.subspan(file_offset,std::min<std::uint64_t>(length,file.data.size()-file_offset));
            try {
                backing=std::make_shared<const GuestMemory::MappingLabel>(
                    GuestMemory::MappingLabel{std::string{file.path},file.inode,true,{},shared,!shared,file.data.size()});
            } catch (const std::bad_alloc&) { return error(ENOMEM); }
        } else if (file.kind==FileKind::Zero) {
            shared_zero=shared;
            may_write_zero=(file.flags&3u)==2u;
        } else return error(ENODEV);
    }
    const auto hint=fixed?r[0]:(r[0]&~(kGuestPageSize-1));
    if (fixed && !inMappingArea(hint,length)) return error(EINVAL);

    std::uint32_t address=0;
    if (replace) {
        for (auto page=hint;page<hint+length;page+=kGuestPageSize)
            if (!mapped_pages_.test(mappingPageIndex(page)) && !availableMappingPage(page)) return error(ENOMEM);
        address=hint;
    } else if (inMappingArea(hint,length)) {
        const auto end=hint+length;
        auto page=hint;
        while (page<end && availableMappingPage(page)) page+=kGuestPageSize;
        if (page==end) address=hint;
        else if (fixed) return error(EEXIST);
    }
    const auto length32=static_cast<std::uint32_t>(length);
    if (!address) address=findMappingArea(length32);
    if (!address) return error(ENOMEM);
    if (shared_zero) {
        if ((*permissions&Execute) || (!may_write_zero && (*permissions&Write))) return error(EACCES);
        try {
            if (!file_budget_) file_budget_=std::make_shared<MemoryFile::Budget>();
            auto source=std::make_shared<MemoryFile>(file_budget_,"/dev/zero (deleted)",false);
            if (const int failure=source->truncate(length)) return error(failure);
            backing=std::make_shared<const GuestMemory::MappingLabel>(
                GuestMemory::MappingLabel{source->path(),next_memory_inode_++,true,source,true,may_write_zero});
        } catch (const std::bad_alloc&) { return error(ENOMEM); }
    }
    if (replace) {
        if (!memory_.replaceMapped(address,length32,*permissions,true)) return error(ENOMEM);
    } else {
        try { memory_.map(address,length32,*permissions); }
        catch (const std::invalid_argument&) { return error(ENOMEM); }
        catch (const std::bad_alloc&) { return error(ENOMEM); }
    }
    if (!data.empty()) memory_.initialize(address,data);
    if (backing) memory_.labelRange(address,length32,std::move(backing),file_offset);
    for (auto page=address;page<address+length;page+=kGuestPageSize) {
        const auto index=mappingPageIndex(page);
        mapped_pages_.set(index);
        anonymous_pages_.set(index,anonymous && !shared);
        wipe_on_fork_.reset(index);
    }
    return address;
}

std::uint32_t ArmEabi::remapMemory(const std::array<std::uint32_t,16>& r) {
    const auto address=r[0],flags=r[3];
    const bool fixed=flags&MREMAP_FIXED,may_move=flags&MREMAP_MAYMOVE,keep=flags&kRemapDontUnmap;
    if (address%kGuestPageSize || !r[2] || (flags&~(MREMAP_MAYMOVE|MREMAP_FIXED|kRemapDontUnmap)) ||
        ((fixed || keep) && !may_move) || (keep && r[1]!=r[2])) return error(EINVAL);
    if (!inMappingArea(address,std::max(roundToPage(r[1]),std::uint64_t{kGuestPageSize})) ||
        !mapped_pages_.test(mappingPageIndex(address))) return error(EFAULT);
    if (roundToPage(r[2])>memory_.byteLimit()) return error(ENOMEM);
    const auto length=static_cast<std::uint32_t>(roundToPage(r[1]));
    const auto requested=static_cast<std::uint32_t>(roundToPage(r[2]));
    if (!fixed && !keep && length>=requested) {
        if (length>requested) {
            const auto failure=unmapMemory(address+requested,length-requested);
            if (failure) return failure;
        }
        return address;
    }

    const auto end=address+std::max(length,kGuestPageSize);
    const auto source=memory_.nextMapping(address,end);
    if (!source || source->begin!=address || source->end!=end) return error(EFAULT);
    if (!length && (!source->label || !source->label->shared)) return error(EINVAL);
    const auto index=mappingPageIndex(address);
    const bool anonymous=anonymous_pages_.test(index),wipe=wipe_on_fork_.test(index);
    for (auto page=address;page<end;page+=kGuestPageSize) {
        const auto at=mappingPageIndex(page);
        if (!mapped_pages_.test(at) || anonymous_pages_.test(at)!=anonymous ||
            wipe_on_fork_.test(at)!=wipe) return error(EFAULT);
    }

    std::uint32_t target=0;
    if (fixed || keep) {
        target=r[4];
        const auto target_end=std::uint64_t{target}+requested;
        if (target%kGuestPageSize || target_end>(std::uint64_t{1}<<32) ||
            (target<end && target_end>address)) return error(EINVAL);
        if (fixed) {
            if (!inMappingArea(target,requested)) return error(EINVAL);
            for (auto page=target;page<target_end;page+=kGuestPageSize)
                if (!mapped_pages_.test(mappingPageIndex(page)) && !availableMappingPage(page)) return error(ENOMEM);
        } else if (inMappingArea(target,requested)) {
            // DONTUNMAP accepts a placement hint. Only FIXED can replace a VMA.
            for (auto page=target;page<target_end;page+=kGuestPageSize) {
                if (!availableMappingPage(page)) { target=0;break; }
            }
        } else target=0;
    } else if (length && !keep && inMappingArea(address,requested)) {
        auto at=end;
        while (at<address+requested && availableMappingPage(at)) at+=kGuestPageSize;
        if (at==address+requested) target=address;
    }
    if (!target && may_move) target=findMappingArea(requested);
    if (!target) return error(ENOMEM);

    std::span<const std::uint8_t> bytes;
    if (source->label && source->label->file && !source->label->source) {
        const auto file=resolveFile(source->label->name);
        if (!file || file->kind!=FileKind::Regular) return error(EFAULT);
        bytes=file->data;
    }
    if (!memory_.remap(address,length,target,requested,keep,bytes)) return error(ENOMEM);
    if (target!=address && !keep) {
        for (auto page=address;page<address+length;page+=kGuestPageSize) {
            const auto at=mappingPageIndex(page);
            mapped_pages_.reset(at);
            anonymous_pages_.reset(at);
            wipe_on_fork_.reset(at);
        }
    }
    for (auto page=target;page<target+requested;page+=kGuestPageSize) {
        const auto at=mappingPageIndex(page);
        mapped_pages_.set(at);
        anonymous_pages_.set(at,anonymous);
        wipe_on_fork_.set(at,wipe);
    }
    return target;
}

std::uint32_t ArmEabi::unmapMemory(std::uint32_t address,std::uint32_t size) {
    const auto length=roundToPage(size);
    if (!inMappingArea(address,length)) return error(EINVAL);
    const auto end=address+length;
    for (auto page=address;page<end;page+=kGuestPageSize) {
        if (!mapped_pages_.test(mappingPageIndex(page)) && memory_.access(page,kGuestPageSize,0))
            return error(EINVAL);
    }
    if (stored_mapping_) {
        if (auto e=publishMappings(address,end,false)) return error(e);
    }
    for (auto page=address;page<end;page+=kGuestPageSize) {
        const auto index=mappingPageIndex(page);
        if (mapped_pages_.test(index)) {
            memory_.unmapPage(page);
            mapped_pages_.reset(index);
            anonymous_pages_.reset(index);
            wipe_on_fork_.reset(index);
        }
    }
    return 0;
}

std::uint32_t ArmEabi::protectMemory(std::uint32_t address,std::uint32_t size,std::uint32_t protection) {
    const auto permissions=pagePermissions(protection);
    if (address%kGuestPageSize || !permissions) return error(EINVAL);
    if (!size) return 0;
    const auto length=roundToPage(size);
    if (!memory_.access(address,length,0)) return error(ENOMEM);
    if (!memory_.protect(address,static_cast<std::uint32_t>(length),*permissions)) return error(EACCES);
    return 0;
}

std::uint32_t ArmEabi::syncMemory(std::uint32_t address,std::uint32_t size,std::uint32_t flags) {
    if (address%kGuestPageSize || (flags&~(MS_SYNC|MS_ASYNC|MS_INVALIDATE)) ||
        ((flags&MS_SYNC) && (flags&MS_ASYNC))) return error(EINVAL);
    const auto length=roundToPage(size);
    if (!memory_.access(address,length,0)) return error(ENOMEM);
    // Private copies survive invalidation. Anonymous mappings have no
    // deferred copy. Only shared writable named files require publication.
    if (stored_mapping_ && (flags&MS_SYNC)) return error(publishMappings(address,address+length,true));
    return 0;
}

std::uint32_t ArmEabi::adviseMemory(std::uint32_t address,std::uint32_t size,std::uint32_t advice) {
    constexpr std::uint32_t wipe=18,keep=19; // MADV_WIPEONFORK / MADV_KEEPONFORK
    if (address%kGuestPageSize ||
        (advice!=0 && advice!=wipe && advice!=keep && advice!=MADV_DONTNEED && advice!=MADV_REMOVE))
        return error(EINVAL);
    if (!size) return 0;
    const auto length=roundToPage(size);
    const auto end=address+length;
    if (length>UINT32_MAX || end>(std::uint64_t{1}<<32)) return error(EINVAL);
    if (advice==MADV_DONTNEED || advice==MADV_REMOVE) {
        // Linux still discards mapped portions on either side of a hole.
        bool gap=false;
        for (auto at=std::uint64_t{address};at<end;) {
            const auto range=memory_.nextMapping(static_cast<std::uint32_t>(at),end);
            if (!range) return error(ENOMEM);
            if (at!=range->begin) gap=true;
            const auto& label=range->label;
            if (advice==MADV_REMOVE) {
                if (!label || !label->file) return error(EINVAL);
                // MADV_REMOVE requires a shared mapping with write permission.
                if (!label->shared || !(range->permissions&Write)) return error(EACCES);
                auto* file=dynamic_cast<MemoryFile*>(label->source.get());
                if (!file) return error(EOPNOTSUPP);
                const auto failure=file->allocate(FALLOC_FL_KEEP_SIZE|FALLOC_FL_PUNCH_HOLE,
                                                  range->offset,range->end-range->begin);
                if (failure) return error(failure);
                at=range->end;
                continue;
            }
            std::span<const std::uint8_t> bytes;
            if (label && label->file && !label->source && !label->shared) {
                // The process owns immutable guest files, even after close.
                const auto file=resolveFile(label->name);
                if (!file || file->kind!=FileKind::Regular) return error(EINVAL);
                bytes=file->data;
            }
            if (label && label->name=="[sigpage]") return error(EINVAL);
            if (!memory_.discardPages(range->begin,static_cast<std::uint32_t>(range->end-range->begin),bytes))
                return error(ENOMEM);
            at=range->end;
        }
        return gap?error(ENOMEM):0;
    }
    if (!memory_.access(address,length,0)) return error(ENOMEM);
    if (!advice) return 0;
    if (!inMappingArea(address,length)) return error(EINVAL);
    for (auto page=address;page<address+length;page+=kGuestPageSize)
        if (!anonymous_pages_.test(mappingPageIndex(page))) return error(EINVAL);
    for (auto page=address;page<address+length;page+=kGuestPageSize)
        wipe_on_fork_.set(mappingPageIndex(page),advice==wipe);
    return 0;
}

std::uint32_t ArmEabi::nameMemory(const std::array<std::uint32_t,16>& r) {
    if (r[1]!=PR_SET_VMA_ANON_NAME || r[2]%kGuestPageSize) return error(EINVAL);
    if (!r[3]) return 0;
    const auto length=roundToPage(r[3]);
    if (length>UINT32_MAX || !memory_.access(r[2],length,0)) return error(ENOMEM);
    std::shared_ptr<const GuestMemory::MappingLabel> label;
    if (r[4]) {
        std::array<char,80> name{};
        std::size_t size=0;
        for (;size<name.size();++size) {
            const auto address=std::uint64_t{r[4]}+size;
            std::array<std::uint8_t,1> byte{};
            if (address>UINT32_MAX || !memory_.read(static_cast<std::uint32_t>(address),byte)) return error(EFAULT);
            if (!byte[0]) break;
            if (byte[0]<0x20 || byte[0]>0x7e || std::string_view{"[]\\$`"}.find(byte[0])!=std::string_view::npos)
                return error(EINVAL);
            name[size]=static_cast<char>(byte[0]);
        }
        if (size==name.size()) return error(EINVAL);
        try {
            label=std::make_shared<const GuestMemory::MappingLabel>(
                GuestMemory::MappingLabel{"[anon:"+std::string{name.data(),size}+"]"});
        } catch (const std::bad_alloc&) { return error(ENOMEM); }
    }
    return memory_.labelRange(r[2],static_cast<std::uint32_t>(length),std::move(label),0,true)?0:error(EINVAL);
}

void ArmEabi::dispatch(std::array<std::uint32_t,16>& registers) {
    ++syscall_count;
    // A just-expired masked signal must already be visible to sigpending,
    // signalfd and nonblocking waits at this syscall boundary.
    if (timers_active_) pollSignalTimers();
    const auto number=registers[7];
    // ARM EABI numbers, verified against the pinned NDK asm/unistd-eabi.h.
    switch (number) {
    case 1:case 248:
        exitThread(static_cast<int>(registers[0]&255),number==248);
        if (exit_status>=0 && storage_) publishVolume(true);
        return;
    case 45:registers[0]=programBreak(registers[0]);return;
    case 91:registers[0]=unmapMemory(registers[0],registers[1]);return;
    case 119:case 173: // sigreturn, rt_sigreturn need the complete CPU state at a scheduling boundary.
        returning_from_signal_=true;
        switch_requested_=true;
        return;
    case 120:registers[0]=cloneThread(registers);return;
    case 125:registers[0]=protectMemory(registers[0],registers[1],registers[2]);return;
    case 144:registers[0]=syncMemory(registers[0],registers[1],registers[2]);return;
    case 163:registers[0]=remapMemory(registers);return;
    case 192:registers[0]=mapMemory(registers);return;
    case 220:registers[0]=adviseMemory(registers[0],registers[1],registers[2]);return;
    case 0x0f0005:thread_pointer_=registers[0];registers[0]=0;return; // __ARM_NR_set_tls
    case 0x0f0006:registers[0]=thread_pointer_;return; // __ARM_NR_get_tls
    }
    if (udp_enabled_ && number>=281 && number<=295) {
        registers[0]=udpSyscall(registers);
        return;
    }
    if (const auto result=fileSyscall(registers)) { registers[0]=*result;return; }
    if (const auto result=processSyscall(registers)) { registers[0]=*result;return; }
    registers[0]=error(ENOSYS);
    if (unsupported.size()<32) unsupported.push_back(number);
}
}
