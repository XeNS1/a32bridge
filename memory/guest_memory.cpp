#include "guest_memory.h"
#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace a32bridge {
namespace {
bool validPermissions(std::uint8_t permissions) {
    return permissions==0 || (permissions<=7 && (permissions&Read) && (permissions&(Write|Execute))!=(Write|Execute));
}
bool fail(GuestMemory::Fault* fault, GuestMemory::Fault::Kind kind, std::uint32_t address) noexcept {
    if (fault) *fault={kind,address};
    return false;
}
}
void GuestMemory::markCodeChange(std::uint32_t address, std::uint32_t length) noexcept {
    if (!code_revision_) return;
    changed_begin_ = std::min(changed_begin_, address);
    changed_end_ = std::max(changed_end_, std::uint64_t{address} + length);
}

GuestMemory::CodeChanges GuestMemory::synchronizeCode(CodeToken& cached) {
    const bool same_image = code_revision_ && cached == code_revision_;
    if (same_image && !changed_end_) return {};

    CodeChanges changes{.reset = true};
    if (same_image && changed_end_ <= (std::uint64_t{1} << 32) - kGuestPageSize) {
        // A previously incomplete Thumb-2 instruction can start in the preceding
        // page. Dynarmic records only its first halfword on a fetch fault.
        const auto start = changed_begin_ - 2;
        changes = {false, start, static_cast<std::uint32_t>(changed_end_ - start)};
    }
    if (!code_revision_ || changed_end_) code_revision_ = std::make_shared<const CodeRevision>();
    changed_begin_ = UINT32_MAX;
    changed_end_ = 0;
    cached = code_revision_;
    return changes;
}

std::vector<GuestMemory::CodeChanges> GuestMemory::executableDifferences(const GuestMemory& previous) const {
    // The two page maps are ordered. Compare executable bytes exactly, with
    // no dependence on file names, ELF identity, mapping labels or hashes.
    std::vector<CodeChanges> ranges;
    bool shared=false;
    auto old=previous.pages_.begin(), next=pages_.begin();
    while (old!=previous.pages_.end() || next!=pages_.end()) {
        const auto before=old!=previous.pages_.end()?old->first:UINT32_MAX;
        const auto after=next!=pages_.end()?next->first:UINT32_MAX;
        const auto address=std::min(before,after);
        const bool was_exec=before==address && (old->second.permissions&Execute) && !old->second.beyondEnd();
        const bool now_exec=after==address && (next->second.permissions&Execute) && !next->second.beyondEnd();
        if (was_exec && now_exec && old->second.bytes==next->second.bytes) {
            shared=true;
        } else if (was_exec || now_exec) {
            // Include a possible Thumb-2 prefix in the preceding page, even
            // if the earlier translation ended with a failed second fetch.
            if (address>UINT32_MAX-kGuestPageSize) return {{.reset=true}};
            const auto start=address-2;
            const auto end=address+kGuestPageSize;
            if (!ranges.empty() && ranges.back().address+ranges.back().length>=start)
                ranges.back().length=end-ranges.back().address;
            else ranges.push_back({false,start,end-start});
        }
        if (before==address) ++old;
        if (after==address) ++next;
    }
    // A new program with no reusable executable mapping can reclaim the
    // entire arena in one step instead of unlinking each abandoned block.
    if (!shared) return {{.reset=true}};
    return ranges;
}

void GuestMemory::map(std::uint32_t address, std::uint32_t length, std::uint8_t permissions) {
    const auto end = std::uint64_t{address} + length;
    if (address < kGuestPageSize || address % kGuestPageSize || !length || length % kGuestPageSize
        || end > (std::uint64_t{1} << 32) || !validPermissions(permissions) || length > byteLimit()
        || mappedBytes() > byteLimit() - length)
        throw std::invalid_argument("guest_mapping_invalid");
    const auto after=pages_.lower_bound(address);
    if (after!=pages_.end() && after->first<end) throw std::invalid_argument("guest_mapping_overlap");
    std::uint64_t next=address;
    try {
        for (;next<end;next+=kGuestPageSize)
            pages_.emplace_hint(after,static_cast<std::uint32_t>(next),Page{{},permissions});
    } catch (...) {
        for (std::uint64_t page=address;page<next;page+=kGuestPageSize)
            unmapPage(static_cast<std::uint32_t>(page));
        throw;
    }
    peak_pages_=std::max(peak_pages_,pages_.size());
    if (permissions & Execute) markCodeChange(address, length);
}
void GuestMemory::markDataChange(std::uint32_t address,std::uint32_t length) noexcept {
    if (!length) return;
    const auto first=address/kGuestPageSize;
    data_changes_.first=std::min(data_changes_.first,first);
    data_changes_.after=std::max(data_changes_.after,first+length/kGuestPageSize);
}

bool GuestMemory::unmapPage(std::uint32_t address) noexcept {
    const auto it = pages_.find(address);
    if (it == pages_.end()) return false;
    if (it->second.permissions & Execute) markCodeChange(address, kGuestPageSize);
    markDataChange(address,kGuestPageSize);
    pages_.erase(it);
    return true;
}
bool GuestMemory::replaceMapped(std::uint32_t address,std::uint32_t length,std::uint8_t permissions,
                                bool fill_holes) noexcept {
    const auto end=std::uint64_t{address}+length;
    if (!address || address%kGuestPageSize || !length || length%kGuestPageSize ||
        length>byteLimit() || end>(std::uint64_t{1}<<32) || !validPermissions(permissions)) return false;
    decltype(pages_) fresh;
    const auto first=pages_.lower_bound(address);
    auto after=first;
    try {
        for (std::uint64_t pos=address;pos<end;pos+=kGuestPageSize) {
            if (after!=pages_.end() && after->first==pos) { ++after;continue; }
            if (!fill_holes || pages_.size()+fresh.size()>=byteLimit()/kGuestPageSize) return false;
            fresh.emplace_hint(fresh.end(),static_cast<std::uint32_t>(pos),Page{{},permissions});
        }
    } catch (const std::bad_alloc&) { return false; }
    // The destination may contain holes mixed with old mappings. Only
    // overwrite the old bytes after every missing page has been reserved.
    if (first!=after) markDataChange(address,length);
    for (auto it=first;it!=after;++it) {
        auto& mapped=it->second;
        if (mapped.permissions&Execute) markCodeChange(it->first,kGuestPageSize);
        mapped = Page{{},permissions};
    }
    pages_.merge(fresh);
    peak_pages_=std::max(peak_pages_,pages_.size());
    if (permissions&Execute) markCodeChange(address,length);
    return true;
}
bool GuestMemory::Page::beyondEnd() const noexcept {
    return label && offset>=(label->source?label->source->size():label->image_size);
}

bool GuestMemory::Page::permits(std::uint8_t requested) const noexcept {
    if (!label) return true;
    // Mutable backing pages can have writable aliases. Leave them out of
    // executable mappings and the translation cache.
    return (!(requested&Execute) || !label->source) && (!(requested&Write) || label->may_write);
}

const std::uint8_t* GuestMemory::Page::data() const noexcept {
    if (!label) return bytes.data();
    if (!label->source) return offset>=label->image_size?nullptr:bytes.data();
    if (private_copy) return beyondEnd()?nullptr:bytes.data();
    return label->source->faultPage(offset);
}

std::uint8_t* GuestMemory::Page::modify() noexcept {
    if (!label) return bytes.data();
    if (!label->source) return offset>=label->image_size?nullptr:bytes.data();
    if (private_copy) return beyondEnd()?nullptr:bytes.data();
    auto* source=label->source->faultPage(offset);
    if (!source || label->shared) return source;
    std::memcpy(bytes.data(),source,kGuestPageSize);
    private_copy=true;
    return bytes.data();
}

bool GuestMemory::hasSharedMapping(const PageSource& source) const noexcept {
    return std::any_of(pages_.begin(),pages_.end(),[&](const auto& entry) {
        const auto& label=entry.second.label;
        return label && label->shared && label->source.get()==&source;
    });
}

bool GuestMemory::beyondEnd(std::uint32_t address) const noexcept {
    const auto it=pages_.find(address&~(kGuestPageSize-1));
    return it!=pages_.end() && it->second.beyondEnd();
}

void GuestMemory::truncateMappings(const PageSource& source) noexcept {
    // A private copy is lost when its whole page falls beyond EOF. If the
    // file grows back into that page the next access must see the new data.
    for (auto& [base,page]:pages_) {
        if (page.private_copy && page.label->source.get()==&source && page.offset>=source.size())
            page.private_copy=false;
    }
}

bool GuestMemory::protect(std::uint32_t address,std::uint32_t length,std::uint8_t permissions) noexcept {
    const auto end=std::uint64_t{address}+length;
    if (address%kGuestPageSize || !length || length%kGuestPageSize || !validPermissions(permissions) ||
        end>(std::uint64_t{1}<<32)) return false;
    const auto first=pages_.find(address);
    auto after=first;
    for (std::uint64_t base=address;base<end;base+=kGuestPageSize,++after) {
        if (after==pages_.end() || after->first!=base || !after->second.permits(permissions)) return false;
    }
    for (auto it=first;it!=after;++it) {
        auto& mapped=it->second;
        if ((mapped.permissions ^ permissions) & Execute) markCodeChange(it->first,kGuestPageSize);
        if (mapped.permissions!=permissions) markDataChange(it->first,kGuestPageSize);
        mapped.permissions = permissions;
    }
    return true;
}
bool GuestMemory::access(std::uint32_t address, std::size_t length, std::uint8_t permissions,
                         Fault* fault) const {
    if (!length) return true;
    if (length > UINT32_MAX || (!fault && std::uint64_t{address}+length>(std::uint64_t{1}<<32)))
        return fail(fault,Fault::Unmapped,0);
    const auto end = std::uint64_t{address} + length;
    std::uint64_t page=address&~(kGuestPageSize-1);
    auto it=pages_.find(static_cast<std::uint32_t>(page));
    for (;;) {
        const auto at=static_cast<std::uint32_t>(std::max<std::uint64_t>(address,page));
        if (it==pages_.end() || it->first!=page) return fail(fault,Fault::Unmapped,at);
        if ((it->second.permissions & permissions) != permissions) return fail(fault,Fault::Protection,at);
        if (permissions && !it->second.data()) return fail(fault,Fault::Backing,at);
        page+=kGuestPageSize;
        if (page>=end) return true;
        ++it;
    }
}
const std::uint8_t* GuestMemory::executablePage(std::uint32_t base) const noexcept {
    const auto it=pages_.find(base);
    if (it==pages_.end() || it->second.permissions!=(Read|Execute)) return nullptr;
    return it->second.data();
}

GuestMemory::BorrowedPage GuestMemory::borrowPage(std::uint32_t base) noexcept {
    const auto it = pages_.find(base);
    if (it==pages_.end() || !(it->second.permissions&Read)) return {};
    auto& page=it->second;
    const bool writable=page.permissions==(Read|Write);
    if (!page.label || !page.label->source)
        return {page.beyondEnd()?nullptr:page.bytes.data(),writable,false};
    // A first write can detach a private page. Until then both loads and
    // stores use callbacks, so no cached load can observe an obsolete alias.
    if (!writable || (!page.label->shared && !page.private_copy)) return {};
    return {page.modify(),true,true};
}

bool GuestMemory::read(std::uint32_t address, std::span<std::uint8_t> bytes, std::uint8_t permissions,
                       Fault* fault) const {
    if (bytes.empty()) return true;
    const auto offset_in_page = address % kGuestPageSize;
    if (bytes.size() <= kGuestPageSize - offset_in_page) {
        const auto it = pages_.find(address - offset_in_page);
        if (it==pages_.end()) return fail(fault,Fault::Unmapped,address);
        if ((it->second.permissions & permissions) != permissions) return fail(fault,Fault::Protection,address);
        const auto* source=it->second.data();
        if (!source) return fail(fault,Fault::Backing,address);
        std::memmove(bytes.data(),source+offset_in_page,bytes.size());
        return true;
    }
    // Check the complete range first. A fault on a later page must not mutate
    // either the destination buffer or guest memory.
    if (!access(address, bytes.size(), permissions, fault)) return false;
    std::size_t copied = 0;
    auto it=pages_.find(address-offset_in_page);
    while (copied < bytes.size()) {
        const auto at = address + static_cast<std::uint32_t>(copied);
        const auto offset = at % kGuestPageSize;
        const auto count = std::min(bytes.size() - copied, std::size_t{kGuestPageSize - offset});
        const auto* source=it->second.data();
        if (!source) return fail(fault,Fault::Backing,at);
        std::memmove(bytes.data()+copied,source+offset,count);
        copied += count;
        ++it;
    }
    return true;
}
bool GuestMemory::copyIn(std::uint32_t address, std::span<const std::uint8_t> bytes, Fault* fault) {
    std::size_t copied = 0;
    auto it=pages_.find(address&~(kGuestPageSize-1));
    while (copied < bytes.size()) {
        const auto at = address + static_cast<std::uint32_t>(copied);
        const auto offset = at % kGuestPageSize;
        const auto count = std::min(bytes.size() - copied, std::size_t{kGuestPageSize - offset});
        auto& page=it->second;
        if (page.permissions & Execute) markCodeChange(at, static_cast<std::uint32_t>(count));
        auto* target=page.modify();
        if (!target) return fail(fault,Fault::Backing,at);
        std::memmove(target+offset,bytes.data()+copied,count);
        copied += count;
        ++it;
    }
    return true;
}
bool GuestMemory::write(std::uint32_t address, std::span<const std::uint8_t> bytes, Fault* fault) {
    if (bytes.empty()) return true;
    const auto offset = address % kGuestPageSize;
    if (bytes.size() <= kGuestPageSize - offset) {
        const auto it = pages_.find(address - offset);
        if (it==pages_.end()) return fail(fault,Fault::Unmapped,address);
        if (!(it->second.permissions & Write)) return fail(fault,Fault::Protection,address);
        auto* target=it->second.modify();
        if (!target) return fail(fault,Fault::Backing,address);
        std::memmove(target+offset,bytes.data(),bytes.size());
        return true;
    }
    if (!access(address, bytes.size(), Write, fault)) return false;
    return copyIn(address,bytes,fault);
}
void GuestMemory::initialize(std::uint32_t address, std::span<const std::uint8_t> bytes) {
    if (!access(address, bytes.size(), 0)) throw std::invalid_argument("guest_initialization_unmapped");
    if (!copyIn(address,bytes)) throw std::invalid_argument("guest_initialization_unavailable");
}
void GuestMemory::makeReadOnly(std::uint32_t address, std::uint32_t length) {
    if (!length || address%kGuestPageSize || length%kGuestPageSize || !access(address,length,Read))
        throw std::invalid_argument("guest_readonly_range_invalid");
    markDataChange(address,length);
    const auto end=std::uint64_t{address}+length;
    for (auto it=pages_.find(address);it!=pages_.end() && it->first<end;++it)
        it->second.permissions &= ~Write;
}

bool GuestMemory::labelRange(std::uint32_t address,std::uint32_t length,std::shared_ptr<const MappingLabel> label,
                             std::uint64_t offset,bool anonymous_only) noexcept {
    if (address%kGuestPageSize || length%kGuestPageSize || !length ||
        offset>UINT64_MAX-length || !access(address,length,0)) return false;
    const auto first=pages_.lower_bound(address);
    const auto end_address=std::uint64_t{address}+length;
    const auto last=end_address>UINT32_MAX?pages_.end():pages_.lower_bound(static_cast<std::uint32_t>(end_address));
    if (anonymous_only && std::any_of(first,last,[](const auto& page) {
        return page.second.label && page.second.label->file;
    })) return false;
    for (auto page=first;page!=last;++page) {
        const auto& target=page->second;
        if (target.label && target.label->source) return false;
        if (label && label->source && ((target.permissions&Execute) ||
            ((target.permissions&Write) && !label->may_write))) return false;
    }
    for (auto page=first;page!=last;++page) {
        const bool blocked=page->second.beyondEnd();
        page->second.label=label;
        page->second.offset=label && label->file?offset+page->first-address:0;
        if ((label && label->source) || blocked!=page->second.beyondEnd()) markDataChange(page->first,kGuestPageSize);
        if ((page->second.permissions&Execute) && blocked!=page->second.beyondEnd())
            markCodeChange(page->first,kGuestPageSize);
    }
    return true;
}

std::optional<GuestMemory::MappingRange> GuestMemory::nextMapping(std::uint32_t begin,std::uint64_t end) const noexcept {
    if (begin%kGuestPageSize || end%kGuestPageSize || begin>=end) return std::nullopt;
    auto it=pages_.lower_bound(begin);
    if (it==pages_.end() || it->first>=end) return std::nullopt;
    const auto& [base,first]=*it;
    MappingRange range{base,std::uint64_t{base}+kGuestPageSize,first.offset,first.permissions,first.label};
    for (++it;it!=pages_.end() && it->first==range.end && range.end<end;++it) {
        const auto& page=it->second;
        if (page.permissions!=first.permissions || page.label!=first.label ||
            (first.label && first.label->file && first.offset+range.end-base!=page.offset)) break;
        range.end+=kGuestPageSize;
    }
    return range;
}

void GuestMemory::Page::restore(std::span<const std::uint8_t> file) noexcept {
    if (label && label->source) {
        private_copy=false;
        return;
    }
    std::size_t count=0;
    if (label && label->file && offset<file.size()) {
        count=std::min<std::size_t>(file.size()-offset,kGuestPageSize);
        std::memmove(bytes.data(),file.data()+offset,count);
    }
    std::fill(bytes.begin()+count,bytes.end(),0);
}

bool GuestMemory::discardPages(std::uint32_t address,std::uint32_t length,
                               std::span<const std::uint8_t> file) noexcept {
    if (address%kGuestPageSize || length%kGuestPageSize || !length) return false;
    const auto end=std::uint64_t{address}+length;
    const auto range=nextMapping(address,end);
    if (!range || range->begin!=address || range->end!=end) return false;
    // Shared file writes already reside in the backing store. On a private
    // view, releasing the detached page restores the live file at next fault.
    if (range->label && range->label->shared) return true;
    markDataChange(address,length);
    if (range->permissions&Execute) markCodeChange(address,length);
    for (auto it=pages_.lower_bound(address);it!=pages_.end() && it->first<end;++it)
        it->second.restore(file);
    return true;
}

bool GuestMemory::remap(std::uint32_t address,std::uint32_t length,std::uint32_t destination,
                        std::uint32_t new_length,bool keep,std::span<const std::uint8_t> file) {
    constexpr auto limit=std::uint64_t{1}<<32;
    const auto end=std::uint64_t{address}+std::max(length,kGuestPageSize);
    const auto new_end=std::uint64_t{destination}+new_length;
    const bool moving=address!=destination;
    if (!destination || !new_length || (address|length|destination|new_length)%kGuestPageSize ||
        end>limit || new_end>limit || new_length>byteLimit() ||
        (keep && (!moving || length!=new_length)) || (!length && !moving) ||
        (moving && destination<end && new_end>address)) return false;
    const auto range=nextMapping(address,end);
    if (!range || range->begin!=address || range->end!=end || range->offset>UINT64_MAX-new_length ||
        (!length && (!range->label || !range->label->shared))) return false;
    if (range->label && range->label->image_size!=UINT64_MAX &&
        range->label->image_size!=file.size()) return false;
    // A move may replace existing destination mappings, but an in-place
    // expansion is permitted only if all following pages are free.
    std::size_t retained=mappedBytes()-(keep?0:length);
    const auto first=pages_.lower_bound(destination);
    auto after=first;
    for (;after!=pages_.end() && after->first<new_end;++after) {
        if (!moving && after->first>=end) return false;
        if (moving) retained-=kGuestPageSize;
    }
    if (retained>byteLimit()-new_length) return false;

    // Stage every allocation before changing either interval. Extracting
    // and rekeying the old map nodes does not copy their 4 KiB payloads.
    decltype(pages_) fresh;
    const auto prepare=[&](std::uint32_t base,std::uint32_t start,std::uint32_t size) {
        for (auto pos=start;pos<size;pos+=kGuestPageSize) {
            const auto offset=range->label && range->label->file?range->offset+pos:0;
            auto it=fresh.emplace_hint(fresh.end(),base+pos,Page{{},range->permissions,range->label,offset});
            if (range->label && range->label->file && !range->label->source)
                it->second.restore(file);
        }
    };
    try {
        prepare(destination,length,new_length);
        if (keep) prepare(address,0,length);
    } catch (const std::bad_alloc&) { return false; }
    markDataChange(address,length);
    markDataChange(destination,new_length);
    if (moving) {
        for (auto it=first;it!=after;++it)
            if (it->second.permissions&Execute) markCodeChange(it->first,kGuestPageSize);
        pages_.erase(first,after);
        for (std::uint32_t pos=0;pos<std::min(length,new_length);pos+=kGuestPageSize) {
            auto node=pages_.extract(address+pos);
            node.key()=destination+pos;
            pages_.insert(std::move(node));
        }
    }
    for (auto pos=new_length;pos<length;pos+=kGuestPageSize) pages_.erase(address+pos);
    pages_.merge(fresh);
    peak_pages_=std::max(peak_pages_,pages_.size());
    if (range->permissions&Execute) {
        if (length) markCodeChange(address,length);
        markCodeChange(destination,new_length);
    }
    return true;
}

std::vector<GuestMemory::MappingRange> GuestMemory::mappingRanges() const {
    std::vector<MappingRange> ranges;
    constexpr auto limit=std::uint64_t{1}<<32;
    for (std::uint64_t address=0;address<limit;) {
        const auto range=nextMapping(static_cast<std::uint32_t>(address),limit);
        if (!range) break;
        ranges.push_back(*range);
        address=range->end;
    }
    return ranges;
}
}
