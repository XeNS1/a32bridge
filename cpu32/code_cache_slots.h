#pragma once

#include <cstddef>
#include <iterator>
#include <map>
#include <optional>
#include <stdexcept>

namespace a32bridge {
// Free intervals below the append cursor of a single code arena. Entries
// arrive only after both incoming and outgoing links have been retired.
class CodeCacheSlots {
public:
    void clear() noexcept {
        by_address_.clear();
        by_size_.clear();
    }

    bool empty() const noexcept { return by_address_.empty(); }

    void release(std::size_t offset,std::size_t size,std::size_t first,std::size_t end) {
        if (!size || (offset|size)%4 || offset<first || offset>end || size>end-offset)
            throw std::out_of_range("invalid retired code block");
        auto next=by_address_.lower_bound(offset);
        if (next!=by_address_.end() && next->first<offset+size)
            throw std::logic_error("overlapping code cache slots");
        if (next!=by_address_.begin()) {
            const auto previous=std::prev(next);
            const auto prev_end=previous->first+previous->second->first;
            if (prev_end>offset) throw std::logic_error("overlapping code cache slots");
            if (prev_end==offset) {
                offset=previous->first;
                size+=previous->second->first;
                erase(previous);
            }
        }
        if (next!=by_address_.end() && next->first==offset+size) {
            size+=next->second->first;
            erase(next);
        }
        insert(offset,size);
    }

    std::optional<std::size_t> take(std::size_t size) {
        if (!size || size%4) throw std::invalid_argument("invalid code block size");
        const auto slot=by_size_.lower_bound(size);
        if (slot==by_size_.end()) return {};
        const auto [available,offset]=*slot;
        erase(by_address_.find(offset));
        if (available!=size) insert(offset+size,available-size);
        return offset;
    }

    CodeCacheSlots()=default;
    CodeCacheSlots(const CodeCacheSlots&)=delete;
    CodeCacheSlots& operator=(const CodeCacheSlots&)=delete;

private:
    using Sizes=std::multimap<std::size_t,std::size_t>;
    using Addresses=std::map<std::size_t,Sizes::iterator>;
    Sizes by_size_;
    Addresses by_address_;
    void erase(Addresses::iterator it) {
        by_size_.erase(it->second);
        by_address_.erase(it);
    }
    void insert(std::size_t offset,std::size_t size) {
        auto slot=by_size_.emplace(size,offset);
        try {
            by_address_.emplace(offset,slot);
        } catch (...) {
            by_size_.erase(slot);
            throw;
        }
    }
};
}
