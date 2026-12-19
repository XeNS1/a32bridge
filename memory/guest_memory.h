#pragma once
#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace a32bridge {
constexpr std::uint32_t kGuestPageSize = 4096;
constexpr std::size_t kGuestMemoryByteLimit = 16*1024*1024;
constexpr std::uint32_t kGuestApplicationByteLimit = 256*1024*1024;
constexpr std::uint32_t kGuestLargeApplicationByteLimit = 1024u*1024*1024;
enum class GuestProfile { Probe, Application, LargeApplication };
enum GuestPermission : std::uint8_t { Execute = 1, Write = 2, Read = 4 };

// Sparse software address space. No guest address is used as a host pointer.
class GuestMemory {
public:
    GuestMemory() = default;
    explicit GuestMemory(GuestProfile profile) : profile_(profile) {}
    GuestProfile profile() const noexcept { return profile_; }
    bool isApplication() const noexcept {
        return profile_==GuestProfile::Application || profile_==GuestProfile::LargeApplication;
    }
    std::uint32_t byteLimit() const noexcept {
        if (profile_==GuestProfile::LargeApplication) return kGuestLargeApplicationByteLimit;
        return profile_==GuestProfile::Application ? kGuestApplicationByteLimit : kGuestMemoryByteLimit;
    }
    // A translation cache may follow a moved image, but never a different revision
    // of executable bytes, including a diverging copy of the same image.
    struct CodeRevision {};
    using CodeToken = std::shared_ptr<const CodeRevision>;
    struct CodeChanges {
        bool reset = false;
        std::uint32_t address = 0, length = 0;
    };
    CodeChanges synchronizeCode(CodeToken& cached);
    // A file-backed mapping keeps its source alive after descriptor close.
    // Borrowed pages are valid until the next operation that can change the
    // file or its mappings. The engine clears data pointers at this boundary.
    class PageSource {
    public:
        virtual ~PageSource()=default;
        virtual std::uint64_t size() const noexcept=0;
        virtual std::uint8_t* faultPage(std::uint64_t offset) noexcept=0;
    };
    struct MappingLabel {
        std::string name;
        std::uint64_t inode=0;
        bool file=false;
        std::shared_ptr<PageSource> source{};
        bool shared=false,may_write=true;
        // Immutable mmap backing. Loader-created segments already include
        // their zero fill and retain the default unbounded image extent.
        std::uint64_t image_size=UINT64_MAX;
    };
    struct MappingRange {
        std::uint32_t begin;
        std::uint64_t end,offset;
        std::uint8_t permissions;
        std::shared_ptr<const MappingLabel> label;
    };
    void map(std::uint32_t address, std::uint32_t length, std::uint8_t permissions);
    bool unmapPage(std::uint32_t address) noexcept;
    bool replaceMapped(std::uint32_t address,std::uint32_t length,std::uint8_t permissions,
                       bool fill_holes=false) noexcept;
    bool protect(std::uint32_t address, std::uint32_t length, std::uint8_t permissions) noexcept;
    // Optional details for the CPU. Report the first inaccessible byte
    // without retrying a failed allocation in a file-backed page.
    struct Fault {
        enum Kind { Unmapped, Protection, Backing } kind;
        std::uint32_t address;
    };
    bool access(std::uint32_t address, std::size_t length, std::uint8_t permissions,
                Fault* fault=nullptr) const;
    bool read(std::uint32_t address, std::span<std::uint8_t> bytes, std::uint8_t permissions=Read,
              Fault* fault=nullptr) const;
    bool write(std::uint32_t address, std::span<const std::uint8_t> bytes, Fault* fault=nullptr);
    // Host initialization; bypasses write permission, never mapping checks.
    void initialize(std::uint32_t address, std::span<const std::uint8_t> bytes);
    // Loader finalization: remove write permission after applying relocations.
    void makeReadOnly(std::uint32_t address, std::uint32_t length);
    bool labelRange(std::uint32_t address,std::uint32_t length,std::shared_ptr<const MappingLabel> label,
                    std::uint64_t offset=0,bool anonymous_only=false) noexcept;
    std::vector<MappingRange> mappingRanges() const;
    // Return the first contiguous mapped interval intersecting [begin,end).
    // Neither inspecting the range nor discarding pages faults in the source.
    std::optional<MappingRange> nextMapping(std::uint32_t begin,std::uint64_t end) const noexcept;
    bool discardPages(std::uint32_t address,std::uint32_t length,
                      std::span<const std::uint8_t> file={}) noexcept;
    // Move complete page nodes, optionally repopulating the original range
    // from its backing. A zero old length creates an alias of a shared view.
    bool remap(std::uint32_t address,std::uint32_t length,std::uint32_t destination,
               std::uint32_t new_length,bool keep,std::span<const std::uint8_t> file={});
    bool hasSharedMapping(const PageSource& source) const noexcept;
    bool beyondEnd(std::uint32_t address) const noexcept;
    void truncateMappings(const PageSource& source) noexcept;
    std::size_t mappedBytes() const { return pages_.size() * kGuestPageSize; }
    std::size_t peakMappedBytes() const { return peak_pages_ * kGuestPageSize; }
private:
    friend class CpuEngine;
    GuestProfile profile_=GuestProfile::Probe;
    // Only the CPU can borrow data pages. Pointers to map nodes are stable
    // across insertions. Invalidate them on permission changes, replacement,
    // removal or a change of backing. Mutable sources have a shorter lifetime.
    // Union of changed page intervals since the last execution boundary.
    // Page indices fit even when the exclusive end address is 2^32.
    struct DataChanges {
        std::uint32_t first=UINT32_MAX,after=0;
        void clear() noexcept { first=UINT32_MAX;after=0; }
        void replace() noexcept { first=0;after=(UINT32_MAX/kGuestPageSize)+1; }
        // Borrowed pointers refer to nodes of a particular page map.
        // A copy can share the code revision, but never those nodes.
        // Assignment replaces the destination; moving also empties the source.
        DataChanges()=default;
        DataChanges(const DataChanges&)=default;
        DataChanges(DataChanges&& source) noexcept : DataChanges(source) { source.replace(); }
        DataChanges& operator=(const DataChanges&) noexcept { replace();return *this; }
        DataChanges& operator=(DataChanges&& source) noexcept {
            replace();source.replace();return *this;
        }
    };
    DataChanges data_changes_;
    void markDataChange(std::uint32_t address,std::uint32_t length) noexcept;
    struct BorrowedPage {
        std::uint8_t* data;
        bool writable,mutable_source;
    };
    BorrowedPage borrowPage(std::uint32_t base) noexcept;
    const std::uint8_t* executablePage(std::uint32_t base) const noexcept;
    bool matchesCode(const CodeToken& token) const noexcept {
        return code_revision_ && code_revision_==token && !changed_end_;
    }
    // Only used at an executor boundary when the previous image still owns
    // the translation cache. Includes transitions to and from fetch faults.
    std::vector<CodeChanges> executableDifferences(const GuestMemory& previous) const;
    struct Page {
        alignas(16) std::array<std::uint8_t,kGuestPageSize> bytes{};
        std::uint8_t permissions;
        std::shared_ptr<const MappingLabel> label{};
        std::uint64_t offset=0;
        bool private_copy=false;
        bool beyondEnd() const noexcept;
        const std::uint8_t* data() const noexcept;
        std::uint8_t* modify() noexcept;
        bool permits(std::uint8_t requested) const noexcept;
        void restore(std::span<const std::uint8_t> file) noexcept;
    };
    std::map<std::uint32_t, Page> pages_;
    std::size_t peak_pages_=0;
    CodeToken code_revision_;
    std::uint32_t changed_begin_ = UINT32_MAX;
    std::uint64_t changed_end_ = 0;
    void markCodeChange(std::uint32_t address, std::uint32_t length) noexcept;
    bool copyIn(std::uint32_t address, std::span<const std::uint8_t> bytes, Fault* fault=nullptr);
};
}
