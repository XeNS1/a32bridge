#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <vector>

namespace a32bridge {
// Index of A32 translations owned by one code arena. The entry point is only
// callable while active. A missing executable page disconnects every incoming
// link. A later mapping at the same address can restore the block after a full
// page comparison. The memory provider never lends a pointer across calls.
template<class Descriptor,class Block>
class TranslatedPages {
public:
    static constexpr std::uint32_t page_size=4096;
    struct Entry {
        Descriptor descriptor;
        Block block;
    };
    struct Changes {
        std::vector<Entry> disconnect,restore,retire;
    };

    void clear() {
        pages_.clear();
        boundary_.clear();
    }

    template<class ReadPage>
    void add(std::uint32_t first,std::uint32_t last,Descriptor descriptor,Block block,ReadPage read) {
        const auto base=first&~(page_size-1);
        // A failed second Thumb fetch can be represented by just its first
        // halfword. Keep all such blocks out of the restorable page index.
        if (last<first || last-base>=page_size-2) {
            boundary_.push_back({first,last,{descriptor,block}});
            return;
        }
        auto [it,inserted]=pages_.try_emplace(base);
        auto& page=it->second;
        if (inserted) {
            if (const auto* source=read(base)) {
                page.snapshot=std::make_unique<Bytes>();
                std::memcpy(page.snapshot->data(),source,page_size);
            }
        }
        if (page.suspended) {
            // A guest fetch from an unmapped address may itself be translated
            // into a fault. Remove that fault before restoring the old code.
            boundary_.push_back({first,last,{descriptor,block}});
        } else {
            page.entries.push_back({descriptor,block});
        }
    }

    template<class ReadPage>
    void invalidate(std::uint32_t first,std::uint32_t last,ReadPage read,Changes& changes) {
        for (auto it=pages_.lower_bound(first&~(page_size-1));it!=pages_.end() && it->first<=last;) {
            auto& page=it->second;
            if (it->first+(page_size-3)<first) {
                ++it;
                continue;
            }
            const auto* bytes=page.snapshot?read(it->first):nullptr;
            const bool same=bytes && std::memcmp(page.snapshot->data(),bytes,page_size)==0;
            const bool suspend=page.snapshot && !bytes;
            if (!same && !page.suspended) append(changes.disconnect,page);
            if (same && page.suspended) append(changes.restore,page);
            if (!same && !suspend) {
                append(changes.retire,page);
                it=pages_.erase(it);
            } else {
                page.suspended=suspend;
                ++it;
            }
        }
        boundary_.erase(std::remove_if(boundary_.begin(),boundary_.end(),[&](const Boundary& item) {
            if (item.first<=item.last && (item.last<first || last<item.first)) return false;
            changes.disconnect.push_back(item.entry);
            changes.retire.push_back(item.entry);
            return true;
        }),boundary_.end());
    }

private:
    using Bytes=std::array<std::uint8_t,page_size>;
    struct Page {
        std::vector<Entry> entries;
        std::unique_ptr<Bytes> snapshot;
        bool suspended=false;
    };
    struct Boundary {
        std::uint32_t first,last;
        Entry entry;
    };
    static void append(std::vector<Entry>& changes,const Page& page) {
        changes.insert(changes.end(),page.entries.begin(),page.entries.end());
    }
    std::map<std::uint32_t,Page> pages_;
    std::vector<Boundary> boundary_;
};
}
