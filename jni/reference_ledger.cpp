#include "reference_ledger.h"
#include <algorithm>
#include <utility>
namespace a32bridge {
namespace {
constexpr std::size_t kReferenceLimit = 64;
constexpr unsigned kMaxNestedFrames = 8;
constexpr std::uint32_t kTokenEnd = 0x31000401;

void checkArrayElements(GuestArrayKind kind,std::span<const GuestArrayElement> values) {
    const auto width=guestArrayWidth(kind);
    if (width==sizeof(GuestArrayElement)) return;
    const GuestArrayElement limit=kind==GuestArrayKind::Boolean ? 1 : (GuestArrayElement{1} << (width*8))-1;
    if (std::any_of(values.begin(),values.end(),[=](auto value){return value>limit;}))
        throw std::invalid_argument("array_element_bits_invalid");
}
}
void ReferenceLedger::begin(){if(frame_depth_)throw std::invalid_argument("reference_frame_active");frame_depth_=1;}
bool ReferenceLedger::pushLocalFrame(std::uint32_t capacity) {
    if (!frame_depth_ || !capacity) throw std::invalid_argument("reference_frame_or_capacity_invalid");
    if (frame_depth_ > kMaxNestedFrames) {
        backend_.localFrameCapacityExceeded();
        return false;
    }
    if (!ensureLocalCapacity(capacity)) return false;
    ++frame_depth_;
    return true;
}
bool ReferenceLedger::ensureLocalCapacity(std::uint32_t capacity) {
    if (!frame_depth_) throw std::invalid_argument("reference_frame_inactive");
    if (capacity > kReferenceLimit - entries_.size() || capacity > kTokenEnd - next_) {
        backend_.localFrameCapacityExceeded();
        return false;
    }
    return backend_.reserveLocalReferences(capacity);
}
std::uint32_t ReferenceLedger::popLocalFrame(std::uint32_t result) {
    if (frame_depth_ <= 1) throw std::invalid_argument("reference_nested_frame_inactive");
    std::uint32_t promoted = 0;
    Entry source{};
    if (result) {
        source = lookup(result);
        if (source.kind == Kind::Local && source.frame_depth == frame_depth_) {
            if (next_ == kTokenEnd) throw std::invalid_argument("reference_token_limit");
            // The ART handle is already local to this native invocation. Give it
            // a fresh guest token in the parent and invalidate the child token.
            auto entry = entries_.extract(result);
            promoted = next_++;
            entry.key() = promoted;
            --entry.mapped().frame_depth;
            entries_.insert(std::move(entry));
        }
    }
    for (auto it = entries_.begin(); it != entries_.end();) {
        if (!persistent(it->second.kind) && it->second.frame_depth == frame_depth_) it = retireLocal(it);
        else ++it;
    }
    --frame_depth_;
    if (!result || promoted) return promoted;
    capacity();
    return insert(backend_.clone(source.handle, false), Kind::Local, source.array);
}
void ReferenceLedger::capacity()const{if(!frame_depth_ || entries_.size()>=kReferenceLimit || next_>=kTokenEnd)throw std::invalid_argument("reference_scope_or_capacity");}
ReferenceLedger::Entry ReferenceLedger::lookup(std::uint32_t t)const{
    if(!frame_depth_)throw std::invalid_argument("reference_frame_inactive");
    const auto it=entries_.find(t);if(it==entries_.end())throw std::invalid_argument("reference_stale_or_unknown");return it->second;
}
std::uint32_t ReferenceLedger::insert(ReferenceHandle h,Kind k,std::optional<GuestArrayKind> array){
    if(!h)return 0;
    const auto t=next_++;
    try {
        entries_.emplace(t,Entry{h,k,array,frame_depth_});
    } catch (...) {
        if (k==Kind::Weak) backend_.dropWeak(h);
        else if (k!=Kind::Borrowed) backend_.drop(h,k==Kind::Global);
        throw;
    }
    if(k==Kind::Global){++global_created;global_peak=std::max(global_peak,static_cast<unsigned>(globalCount()));}
    if(k==Kind::Local)++local_created;
    if(k==Kind::Weak)++weak_created;
    return t;
}
std::uint32_t ReferenceLedger::borrow(ReferenceHandle h){capacity();if(!h)return 0;if(backend_.length(h)>128)throw std::invalid_argument("reference_utf16_limit");return insert(h,Kind::Borrowed);}
std::uint32_t ReferenceLedger::clone(std::uint32_t t,bool g){capacity();if(!t)return 0;const auto e=lookup(t);return insert(backend_.clone(e.handle,g),g?Kind::Global:Kind::Local,e.array);}
void ReferenceLedger::erase(std::uint32_t t,bool g){
    if(!frame_depth_)throw std::invalid_argument("reference_frame_inactive");
    if(!t)return;
    const auto e=lookup(t);if(e.kind==Kind::Weak || (e.kind==Kind::Global)!=g)throw std::invalid_argument("reference_wrong_kind");
    if(e.kind!=Kind::Borrowed){backend_.drop(e.handle,g);if(g)++global_deleted;else ++local_deleted;}else ++borrowed_retired;
    entries_.erase(t);
}
std::uint32_t ReferenceLedger::makeWeak(std::uint32_t token) {
    if (!frame_depth_) throw std::invalid_argument("reference_frame_inactive");
    if (!token) return 0;
    capacity();
    const auto source=lookup(token);
    return insert(backend_.makeWeak(source.handle),Kind::Weak,source.array);
}
void ReferenceLedger::eraseWeak(std::uint32_t token) {
    if (!frame_depth_) throw std::invalid_argument("reference_frame_inactive");
    if (!token) return;
    const auto entry=lookup(token);
    if (entry.kind!=Kind::Weak) throw std::invalid_argument("reference_wrong_kind");
    backend_.dropWeak(entry.handle);
    entries_.erase(token);
    ++weak_deleted;
}
bool ReferenceLedger::same(std::uint32_t a,std::uint32_t b){
    if(!frame_depth_)throw std::invalid_argument("reference_frame_inactive");
    const auto ah=a?lookup(a).handle:0,bh=b?lookup(b).handle:0;return backend_.same(ah,bh);
}
GuestReferenceType ReferenceLedger::type(std::uint32_t token) const {
    if (!frame_depth_) throw std::invalid_argument("reference_frame_inactive");
    if (!token) return GuestReferenceType::Invalid;
    const auto kind=lookup(token).kind;
    if (kind==Kind::Weak) return GuestReferenceType::WeakGlobal;
    return kind==Kind::Global ? GuestReferenceType::Global : GuestReferenceType::Local;
}
std::uint32_t ReferenceLedger::make(std::span<const std::uint16_t> u){capacity();if(u.size()>128)throw std::invalid_argument("reference_utf16_limit");return insert(backend_.make(u),Kind::Local);}
std::uint32_t ReferenceLedger::length(std::uint32_t t){const auto e=lookup(t);if(e.array || e.kind==Kind::Weak)throw std::invalid_argument("reference_not_strong_string");return backend_.length(e.handle);}
std::vector<std::uint16_t> ReferenceLedger::region(std::uint32_t t,std::uint32_t a,std::uint32_t n){
    const auto e=lookup(t);if(e.array || e.kind==Kind::Weak)throw std::invalid_argument("reference_not_strong_string");const auto size=backend_.length(e.handle);
    if(a>size || n>size-a || n>128)throw std::invalid_argument("reference_string_range");
    return backend_.region(e.handle,a,n);
}
ReferenceHandle ReferenceLedger::escape(std::uint32_t t){if(!t)return 0;const auto e=lookup(t);if(e.array || e.kind!=Kind::Local)throw std::invalid_argument("reference_return_must_be_local_string");entries_.erase(t);++local_escaped;return e.handle;}
std::size_t ReferenceLedger::globalCount()const{std::size_t n=0;for(const auto& [t,e]:entries_){(void)t;n+=e.kind==Kind::Global;}return n;}
std::size_t ReferenceLedger::weakCount()const{return std::count_if(entries_.begin(),entries_.end(),[](const auto& entry){return entry.second.kind==Kind::Weak;});}
std::size_t ReferenceLedger::localCount()const{return entries_.size()-globalCount()-weakCount();}
void ReferenceLedger::end()noexcept{
    for(auto it=entries_.begin();it!=entries_.end();){
        if(persistent(it->second.kind)){++it;continue;}
        it=retireLocal(it);
    }frame_depth_=0;
}
ReferenceLedger::Entries::iterator ReferenceLedger::retireLocal(Entries::iterator entry) noexcept {
    if (entry->second.kind == Kind::Local) {
        try {
            backend_.drop(entry->second.handle, false);
            ++local_deleted;
        } catch (...) {
            cleanup_ok_ = false;
        }
    } else {
        ++borrowed_retired;
    }
    return entries_.erase(entry);
}
bool ReferenceLedger::cleanup()noexcept{
    end();for(auto it=entries_.begin();it!=entries_.end();){
        try {
            if (it->second.kind==Kind::Weak) { backend_.dropWeak(it->second.handle);++weak_deleted; }
            else { backend_.drop(it->second.handle,true);++global_deleted; }
            it=entries_.erase(it);
        } catch (...) { cleanup_ok_=false;++it; }
    }return entries_.empty() && cleanup_ok_;
}
}

namespace a32bridge {
ReferenceLedger::Entry ReferenceLedger::arrayEntry(std::uint32_t t,GuestArrayKind k)const{const auto e=lookup(t);if(e.array!=k || e.kind==Kind::Weak)throw std::invalid_argument("array_wrong_element_kind");return e;}
std::uint32_t ReferenceLedger::borrowArray(ReferenceHandle h,GuestArrayKind k){capacity();if(!h)throw std::invalid_argument("array_null_input");if(backend_.arrayLength(h,k)>kArrayElementLimit)throw std::invalid_argument("array_element_limit");return insert(h,Kind::Borrowed,k);}
std::uint32_t ReferenceLedger::makeArray(GuestArrayKind k,std::uint32_t n){capacity();if(n>kArrayElementLimit)throw std::invalid_argument("array_element_limit");return insert(backend_.arrayMake(k,n),Kind::Local,k);}
GuestArrayKind ReferenceLedger::arrayKind(std::uint32_t token) const {
    const auto entry=lookup(token);
    if (!entry.array || entry.kind==Kind::Weak) throw std::invalid_argument("reference_not_array");
    return *entry.array;
}
std::uint32_t ReferenceLedger::arrayLength(std::uint32_t t){const auto e=lookup(t);if(!e.array || e.kind==Kind::Weak)throw std::invalid_argument("reference_not_array");const auto n=backend_.arrayLength(e.handle,*e.array);if(n>kArrayElementLimit)throw std::invalid_argument("array_element_limit");return n;}
std::vector<GuestArrayElement> ReferenceLedger::arrayRegion(std::uint32_t t,GuestArrayKind k,std::uint32_t a,std::uint32_t n){const auto e=arrayEntry(t,k);const auto size=arrayLength(t);if(a>size || n>size-a || n>kArrayElementLimit)throw std::invalid_argument("array_region_range");auto result=backend_.arrayRegion(e.handle,k,a,n);if(result.size()!=n)throw std::invalid_argument("array_host_region_length");checkArrayElements(k,result);return result;}
void ReferenceLedger::arraySetRegion(std::uint32_t t,GuestArrayKind k,std::uint32_t a,std::span<const GuestArrayElement> u){const auto e=arrayEntry(t,k);const auto size=arrayLength(t);if(a>size || u.size()>size-a || u.size()>kArrayElementLimit)throw std::invalid_argument("array_region_range");checkArrayElements(k,u);backend_.arraySetRegion(e.handle,k,a,u);}
void ReferenceLedger::arrayWriteBack(std::uint32_t token,GuestArrayKind kind,std::span<const GuestArrayElement> values) {
    const auto entry=arrayEntry(token,kind);
    if (values.size()>kArrayElementLimit) throw std::invalid_argument("array_element_limit");
    checkArrayElements(kind,values);
    // Java arrays have immutable length. This copy was sized at acquisition.
    backend_.arrayWriteBack(entry.handle,kind,values);
}
ReferenceHandle ReferenceLedger::escapeArray(std::uint32_t t,GuestArrayKind k){if(!t)return 0;const auto e=arrayEntry(t,k);if(e.kind!=Kind::Local)throw std::invalid_argument("array_return_must_be_local");entries_.erase(t);++local_escaped;return e.handle;}
}
