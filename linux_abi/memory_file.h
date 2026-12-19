#pragma once

#include "guest_memory.h"
#include <array>
#include <cstdint>
#include <map>
#include <chrono>
#include <memory>
#include <string>
#include <vector>

namespace a32bridge {

// Sparse, anonymous guest file. The open-file description owns the position
// and status flags. This object owns the inode, storage and file seals.
class MemoryFile final : public GuestMemory::PageSource {
public:
    struct Budget {
        static constexpr std::size_t limit=kGuestMemoryByteLimit/kGuestPageSize;
        std::size_t available=limit;
    };
    MemoryFile(std::shared_ptr<Budget> budget,std::string path,bool allow_sealing);
    const std::string& path() const { return path_; }
    // Anonymous memfds do not pay for wall-clock timestamps.
    void trackChanges() noexcept { tracked_=true;modified(); }
    std::uint64_t modifiedNanos() const noexcept { return modified_ns_; }
    bool dirty() const noexcept { return dirty_; }
    void published() noexcept { dirty_=false; }
    void restored(std::uint64_t stamp) noexcept { modified_ns_=stamp;dirty_=false;tracked_=true; }
    std::uint64_t size() const noexcept override { return size_; }
    std::uint8_t* faultPage(std::uint64_t offset) noexcept override;
    std::uint64_t blocks() const { return pages_.size()*(kGuestPageSize/512); }
    std::uint32_t seals() const { return seals_; }
    bool mayMapShared(bool write) const;
    int addSeals(std::uint32_t flags,const GuestMemory& memory);
    int truncate(std::uint64_t length);
    int allocate(std::uint32_t flags,std::uint64_t offset,std::uint64_t length);
    int seekRegion(std::uint64_t offset,bool data,std::uint64_t& result) const;
    int checkWrite(std::uint64_t offset,std::uint32_t bytes) const;
    // Linux 6.1 fills the current pipe page with consecutive zeros. More
    // recent kernels splice a zero page at the original file offset.
    enum class PipeHoles { Packed, FilePages };
    std::span<const std::uint8_t> readView(std::uint64_t offset,std::uint32_t length,
                                          std::shared_ptr<const std::uint8_t>* pin=nullptr,
                                          PipeHoles holes=PipeHoles::Packed) const noexcept;
    int writeView(std::uint64_t offset,std::span<const std::uint8_t> bytes);
    // Positive count on success or partial progress, negative errno on error.
    int transfer(GuestMemory& memory,std::uint32_t address,std::uint32_t size,
                 std::uint64_t& offset,bool write);

private:
    // Preserve sparse page offsets (including reserved holes) in a volume.
    friend class ArmEabi;
    // Half-open ranges. The volume has one exclusive guest process, so
    // POSIX locks are shared by all its threads and never persisted.
    struct Lock { std::uint64_t begin,end; unsigned type; };
    std::vector<Lock> locks_;
    struct Page {
        alignas(16) std::array<std::uint8_t,kGuestPageSize> bytes{};
        bool initialized=false;
        std::shared_ptr<Budget> budget;
        explicit Page(const std::shared_ptr<Budget>& account):budget(account) { --budget->available; }
        ~Page() { ++budget->available; }
        Page(const Page&)=delete;
        Page& operator=(const Page&)=delete;
    };
    std::shared_ptr<Budget> budget_;
    std::string path_;
    std::uint64_t size_=0,modified_ns_=0;
    bool tracked_=false,dirty_=false,mapped_for_write_=false;
    void modified() noexcept;
    std::uint32_t seals_=0;
    std::map<std::uint64_t,std::shared_ptr<Page>> pages_;
    int ensurePage(std::uint64_t index,Page*& result) noexcept;
};
}
