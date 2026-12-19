#include "arm_eabi.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/falloc.h>
#include <linux/memfd.h>
#include <new>
#include <utility>

namespace a32bridge {
namespace {
constexpr std::uint32_t kLargeFile=0400000;
constexpr std::uint32_t kAllSeals=F_SEAL_SEAL|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_WRITE|F_SEAL_FUTURE_WRITE;
}

MemoryFile::MemoryFile(std::shared_ptr<Budget> budget,std::string path,bool allow_sealing)
    :budget_(std::move(budget)),path_(std::move(path)),seals_(allow_sealing?0:F_SEAL_SEAL) {}

void MemoryFile::modified() noexcept {
    if (!tracked_) return;
    dirty_=true;
    const auto now=std::chrono::system_clock::now().time_since_epoch();
    modified_ns_=std::chrono::duration_cast<std::chrono::nanoseconds>(now).count();
}

int MemoryFile::ensurePage(std::uint64_t index,Page*& result) noexcept {
    auto it=pages_.find(index);
    if (it==pages_.end()) {
        if (!budget_->available) return ENOSPC;
        try { it=pages_.emplace(index,std::make_shared<Page>(budget_)).first; }
        catch (const std::bad_alloc&) { return ENOMEM; }
    }
    result=it->second.get();
    return 0;
}

std::uint8_t* MemoryFile::faultPage(std::uint64_t offset) noexcept {
    Page* page=nullptr;
    if (offset>=size_ || ensurePage(offset/kGuestPageSize,page)) return nullptr;
    page->initialized=true;
    return page->bytes.data();
}

bool MemoryFile::mayMapShared(bool write) const {
    // On the target's 6.1 kernel, a shared VMA on an O_RDWR descriptor
    // conflicts with F_SEAL_WRITE even when initially requested read-only.
    return !(seals_&F_SEAL_WRITE) && (!write || !(seals_&F_SEAL_FUTURE_WRITE));
}

int MemoryFile::addSeals(std::uint32_t flags,const GuestMemory& memory) {
    if (flags&~kAllSeals) return EINVAL;
    if (seals_&F_SEAL_SEAL) return EPERM;
    if ((flags&F_SEAL_WRITE) && !(seals_&F_SEAL_WRITE)) {
        if (memory.hasSharedMapping(*this)) return EBUSY;
        // A sendfile pipe slot keeps a reference even after the input fd
        // is closed. A page removed by truncate is no longer part of the file.
        for (const auto& entry:pages_)
            if (entry.second.use_count()>1) return EBUSY;
    }
    seals_|=flags;
    return 0;
}

int MemoryFile::truncate(std::uint64_t length) {
    if (length>INT64_MAX) return EINVAL;
    if ((length>size_ && (seals_&F_SEAL_GROW)) || (length<size_ && (seals_&F_SEAL_SHRINK))) return EPERM;
    if (length<size_) {
        const auto first_removed=(length+kGuestPageSize-1)/kGuestPageSize;
        pages_.erase(pages_.lower_bound(first_removed),pages_.end());
        if (const auto tail=length%kGuestPageSize) {
            if (const auto it=pages_.find(length/kGuestPageSize);it!=pages_.end()) {
                auto& bytes=it->second->bytes;
                std::fill(bytes.begin()+tail,bytes.end(),0);
            }
        }
    }
    size_=length;
    modified();
    return 0;
}

int MemoryFile::allocate(std::uint32_t flags,std::uint64_t offset,std::uint64_t length) {
    if (!length || offset>INT64_MAX || length>INT64_MAX) return EINVAL;
    if ((flags&~(FALLOC_FL_KEEP_SIZE|FALLOC_FL_PUNCH_HOLE)) || flags==FALLOC_FL_PUNCH_HOLE)
        return EOPNOTSUPP;
    if (length>INT64_MAX-offset) return EFBIG;
    const auto end=offset+length;
    const auto first=offset/kGuestPageSize,last=(end+kGuestPageSize-1)/kGuestPageSize;
    if (flags&FALLOC_FL_PUNCH_HOLE) {
        if (seals_&(F_SEAL_WRITE|F_SEAL_FUTURE_WRITE)) return EPERM;
        // Visit only resident pages, even for holes spanning many gigabytes.
        for (auto it=pages_.lower_bound(first);it!=pages_.end() && it->first<last;) {
            const auto base=it->first*kGuestPageSize;
            const auto begin=std::max(offset,base)-base;
            const auto stop=std::min(end,base+kGuestPageSize)-base;
            if (!begin && stop==kGuestPageSize) {
                it=pages_.erase(it);
            } else {
                auto& bytes=it->second->bytes;
                std::fill(bytes.begin()+begin,bytes.begin()+stop,0);
                ++it;
            }
        }
        modified();
        return 0;
    }
    if ((seals_&F_SEAL_GROW) && end>size_) return EPERM;
    if (last-first>budget_->available+pages_.size()) return ENOSPC;
    // No partially reserved ranges on failure. The temporary pages own their
    // budget charges until the allocation can be committed without copying.
    decltype(pages_) reserved;
    try {
        for (auto page=first;page<last;++page) {
            if (pages_.contains(page)) continue;
            if (!budget_->available) return ENOSPC;
            reserved.emplace_hint(reserved.end(),page,std::make_shared<Page>(budget_));
        }
    } catch (const std::bad_alloc&) { return ENOMEM; }
    // Linux shmem leaves a new reservation uninitialized. A second allocation
    // covering the page initializes it and makes it visible to SEEK_DATA.
    // Do this before merging so newly reserved pages stay holes.
    for (auto it=pages_.lower_bound(first);it!=pages_.end() && it->first<last;++it)
        it->second->initialized=true;
    pages_.merge(reserved);
    if (!(flags&FALLOC_FL_KEEP_SIZE)) size_=std::max(size_,end);
    modified();
    return 0;
}

int MemoryFile::seekRegion(std::uint64_t offset,bool data,std::uint64_t& result) const {
    if (offset>=size_) return ENXIO;
    auto index=offset/kGuestPageSize;
    auto it=pages_.lower_bound(index);
    const bool occupied=it!=pages_.end() && it->first==index && it->second->initialized;
    if (data==occupied) result=offset;
    else if (data) {
        while (it!=pages_.end() && !it->second->initialized) ++it;
        if (it==pages_.end() || it->first*kGuestPageSize>=size_) return ENXIO;
        result=it->first*kGuestPageSize;
    } else {
        while (it!=pages_.end() && it->first==index && it->second->initialized) { ++it;++index; }
        result=std::min(size_,index*kGuestPageSize);
    }
    return 0;
}

int MemoryFile::checkWrite(std::uint64_t offset,std::uint32_t bytes) const {
    if (!bytes) return 0;
    if (seals_&(F_SEAL_WRITE|F_SEAL_FUTURE_WRITE)) return EPERM;
    if (offset>=INT64_MAX) return EFBIG;
    if ((seals_&F_SEAL_GROW) && offset+bytes>size_) return EPERM;
    return 0;
}

std::span<const std::uint8_t> MemoryFile::readView(std::uint64_t offset,std::uint32_t length,
                                                  std::shared_ptr<const std::uint8_t>* pin,
                                                  PipeHoles holes) const noexcept {
    if (offset>=size_) return {};
    static constexpr std::array<std::uint8_t,kGuestPageSize> zeros{};
    const auto skip=offset%kGuestPageSize;
    const auto maximum=std::min<std::uint64_t>({length,size_-offset,kGuestPageSize});
    const auto count=std::min(maximum,kGuestPageSize-skip);
    const auto index=offset/kGuestPageSize;
    auto it=pages_.lower_bound(index);
    if (it==pages_.end() || it->first!=index || !it->second->initialized) {
        if (!pin) return std::span{zeros}.first(count);
        *pin=std::shared_ptr<const std::uint8_t>(std::shared_ptr<Page>{},zeros.data());
        if (holes==PipeHoles::Packed && count<maximum) {
            // An unaligned slot can touch at most two file pages. Stop at
            // the next real page, which must be pinned in a separate slot.
            if (it!=pages_.end() && it->first==index) ++it;
            if (it==pages_.end() || it->first!=index+1 || !it->second->initialized)
                return std::span{zeros}.first(maximum);
        }
        return std::span{zeros}.first(count);
    }
    const auto view=std::span<const std::uint8_t>{it->second->bytes}.subspan(skip,count);
    if (pin) *pin=std::shared_ptr<const std::uint8_t>(it->second,view.data());
    return view;
}

int MemoryFile::writeView(std::uint64_t offset,std::span<const std::uint8_t> bytes) {
    if (bytes.empty()) return 0;
    const auto skip=offset%kGuestPageSize;
    const auto length=std::min<std::size_t>(bytes.size(),kGuestPageSize-skip);
    if (const auto failure=checkWrite(offset,length)) return -failure;
    const auto count=std::min<std::uint64_t>(length,INT64_MAX-offset);
    Page* page=nullptr;
    if (const auto failure=ensurePage(offset/kGuestPageSize,page)) return -failure;
    std::memmove(page->bytes.data()+skip,bytes.data(),count);
    page->initialized=true;
    size_=std::max(size_,offset+count);
    modified();
    return static_cast<int>(count);
}

int MemoryFile::transfer(GuestMemory& memory,std::uint32_t address,std::uint32_t size,
                         std::uint64_t& offset,bool write) {
    if (write) {
        if (const int failure=checkWrite(offset,size)) return -failure;
        size=std::min<std::uint64_t>(size,INT64_MAX-offset);
    } else {
        if (offset>=size_) return 0;
        size=std::min<std::uint64_t>(size,size_-offset);
    }
    std::uint32_t done=0;
    while (done<size) {
        const auto at=address+done;
        const auto page=offset/kGuestPageSize;
        const auto skip=static_cast<std::uint32_t>(offset%kGuestPageSize);
        const auto count=std::min({size-done,kGuestPageSize-skip,kGuestPageSize-at%kGuestPageSize});
        if (write) {
            const auto it=pages_.find(page);
            Page* target=nullptr;
            if (it!=pages_.end()) target=it->second.get();
            else {
                if (!memory.access(at,count,Read)) return done?static_cast<int>(done):-EFAULT;
                // The source itself may be an alias of this sparse file.
                if (const auto failure=ensurePage(page,target)) return done?static_cast<int>(done):-failure;
            }
            if (!memory.read(at,std::span{target->bytes}.subspan(skip,count)))
                return done?static_cast<int>(done):-EFAULT;
            if (!done) modified();
            target->initialized=true;
            size_=std::max(size_,offset+count);
        } else {
            if (!memory.write(at,readView(offset,count))) return done?static_cast<int>(done):-EFAULT;
        }
        offset+=count;
        done+=count;
    }
    return static_cast<int>(done);
}

std::uint32_t ArmEabi::createMemoryFile(std::uint32_t address,std::uint32_t flags) {
    if (flags&~(MFD_CLOEXEC|MFD_ALLOW_SEALING)) return error(EINVAL);
    // Linux reserves six bytes of NAME_MAX for the memfd: prefix.
    std::array<std::uint8_t,250> name{};
    std::size_t length=0;
    for (;length<name.size();++length) {
        if (std::uint64_t{address}+length>UINT32_MAX ||
            !memory_.read(address+length,std::span{name}.subspan(length,1))) return error(EFAULT);
        if (!name[length]) break;
    }
    if (length==name.size()) return error(EINVAL);
    try {
        if (!file_budget_) file_budget_=std::make_shared<MemoryFile::Budget>();
        auto file=std::make_shared<OpenFile>(OpenFile{FileKind::MemFile,O_RDWR|kLargeFile});
        std::string path="/memfd:";
        path.append(reinterpret_cast<const char*>(name.data()),length);
        path+=" (deleted)";
        file->memory_file=std::make_shared<MemoryFile>(file_budget_,std::move(path),flags&MFD_ALLOW_SEALING);
        file->path=file->memory_file->path();
        file->inode=next_memory_inode_++;
        return installDescriptor(0,std::move(file),(flags&MFD_CLOEXEC)!=0);
    } catch (const std::bad_alloc&) { return error(ENOMEM); }
}
}
