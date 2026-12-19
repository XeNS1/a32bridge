#pragma once

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <system_error>
#include <sys/mman.h>
#include <unistd.h>

namespace a32bridge {
// A single host executor owns the cache. Published pages are RX, the unused
// tail is RW. The dispatcher has dedicated pages so it stays executable even
// if publishing a guest block fails inside a dispatch callback.
class CodeCachePermissions {
public:
    CodeCachePermissions(void* memory, std::size_t capacity)
        : base_(static_cast<std::byte*>(memory)), capacity_(capacity) {
        const auto size=::sysconf(_SC_PAGESIZE);
        if (size<=0 || !capacity_ || capacity_%size || reinterpret_cast<std::uintptr_t>(base_)%size)
            throw std::invalid_argument("unaligned host code cache");
        page_size_=static_cast<std::size_t>(size);
    }

    std::size_t sealDispatcher(std::size_t end) {
        if (dispatcher_end_ || !end) throw std::logic_error("invalid dispatcher boundary");
        publish(end);
        dispatcher_end_=published_;
        return published_;
    }

    void beginAppend(std::size_t offset) {
        if (offset<dispatcher_end_ || offset>capacity_) throw std::out_of_range("invalid code cache offset");
        const auto first=offset-offset%page_size_;
        if (first<published_) {
            permissions(first,published_,PROT_READ|PROT_WRITE);
            published_=first;
        }
    }

    void publish(std::size_t end) {
        const auto last=roundUp(end);
        if (last<published_) throw std::out_of_range("noncontiguous code cache publication");
        permissions(published_,last,PROT_READ|PROT_EXEC);
        published_=last;
    }

    // Incoming branches may share the page being published. Keep the range
    // open for the entire link operation, including those incoming edges.
    template<class Update>
    void linkBlock(std::byte* block,std::size_t size,Update update) {
        if (linking_.end) throw std::logic_error("nested code publication");
        const auto range=publishedRange(block,size);
        writable(range,[&] {
            struct Reset {
                Range& current;
                ~Reset() { current={}; }
            } reset{linking_};
            linking_=range;
            update();
        });
    }

    template<class Update>
    void relink(std::byte* block,std::size_t size,Update update) {
        const auto range=publishedRange(block,size);
        if (range.first>=linking_.end || range.end<=linking_.first) {
            writable(range,update);
            return;
        }
        const Range before{std::min(range.first,linking_.first),linking_.first};
        const Range after{linking_.end,std::max(range.end,linking_.end)};
        writable(before,[&] { writable(after,update); });
    }

private:
    struct Range { std::size_t first=0,end=0; };
    Range linking_;
    std::byte* const base_;
    const std::size_t capacity_;
    std::size_t page_size_=0,dispatcher_end_=0,published_=0;

    Range publishedRange(std::byte* block,std::size_t size) const {
        const auto offset=reinterpret_cast<std::uintptr_t>(block)-reinterpret_cast<std::uintptr_t>(base_);
        if (offset<dispatcher_end_ || offset>capacity_ || !size || size>capacity_-offset)
            throw std::out_of_range("invalid code cache relocation");
        if (offset>=published_) return {};
        return {offset-offset%page_size_,std::min(published_,roundUp(offset+size))};
    }
    template<class Update>
    void writable(Range range,Update&& update) {
        if (range.first==range.end) {
            update();
            return;
        }
        permissions(range.first,range.end,PROT_READ|PROT_WRITE);
        try {
            update();
        } catch (...) {
            permissions(range.first,range.end,PROT_READ|PROT_EXEC);
            throw;
        }
        permissions(range.first,range.end,PROT_READ|PROT_EXEC);
    }

    std::size_t roundUp(std::size_t offset) const {
        if (offset>capacity_) throw std::out_of_range("code cache capacity exceeded");
        return offset%page_size_ ? offset+(page_size_-offset%page_size_) : offset;
    }
    void permissions(std::size_t first, std::size_t end, int mode) {
        if (first!=end && ::mprotect(base_+first,end-first,mode)!=0)
            throw std::system_error(errno,std::generic_category(),"JIT cache permissions");
    }
};
}
