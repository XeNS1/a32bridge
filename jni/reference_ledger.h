#pragma once
#include "guest_jni.h"
#include <map>
#include <optional>
#include <stdexcept>
namespace a32bridge {
using ReferenceHandle=std::uintptr_t;
class StringReferenceBackend {
public:
    virtual ~StringReferenceBackend()=default;
    virtual ReferenceHandle clone(ReferenceHandle,bool)=0;
    virtual void drop(ReferenceHandle,bool)=0;
    virtual bool same(ReferenceHandle,ReferenceHandle)=0;
    virtual bool supportsWeakReferences() const { return false; }
    virtual ReferenceHandle makeWeak(ReferenceHandle) { throw std::invalid_argument("weak_references_disabled"); }
    virtual void dropWeak(ReferenceHandle) { throw std::invalid_argument("weak_references_disabled"); }
    virtual bool reserveLocalReferences(std::uint32_t) { return true; }
    virtual void localFrameCapacityExceeded() {}
    virtual ReferenceHandle make(std::span<const std::uint16_t>)=0;
    virtual std::uint32_t length(ReferenceHandle)=0;
    virtual std::vector<std::uint16_t> region(ReferenceHandle,std::uint32_t,std::uint32_t)=0;
    virtual ReferenceHandle arrayMake(GuestArrayKind,std::uint32_t) { throw std::invalid_argument("array_backend_disabled"); }
    virtual std::uint32_t arrayLength(ReferenceHandle,GuestArrayKind) { throw std::invalid_argument("array_backend_disabled"); }
    virtual std::vector<GuestArrayElement> arrayRegion(ReferenceHandle,GuestArrayKind,std::uint32_t,std::uint32_t) { throw std::invalid_argument("array_backend_disabled"); }
    virtual void arraySetRegion(ReferenceHandle,GuestArrayKind,std::uint32_t,std::span<const GuestArrayElement>) { throw std::invalid_argument("array_backend_disabled"); }
    virtual void arrayWriteBack(ReferenceHandle h,GuestArrayKind kind,std::span<const GuestArrayElement> values) {
        arraySetRegion(h,kind,0,values);
    }

};
class ReferenceLedger {
public:
    explicit ReferenceLedger(StringReferenceBackend& b):backend_(b){}
    void begin();void end() noexcept;bool cleanup() noexcept;
    bool pushLocalFrame(std::uint32_t capacity);
    std::uint32_t popLocalFrame(std::uint32_t result);
    bool ensureLocalCapacity(std::uint32_t capacity);
    std::uint32_t borrow(ReferenceHandle);
    std::uint32_t clone(std::uint32_t,bool);void erase(std::uint32_t,bool);
    bool supportsWeakReferences() const { return backend_.supportsWeakReferences(); }
    std::uint32_t makeWeak(std::uint32_t);
    void eraseWeak(std::uint32_t);
    bool same(std::uint32_t,std::uint32_t);
    GuestReferenceType type(std::uint32_t token) const;
    std::uint32_t make(std::span<const std::uint16_t>);
    std::uint32_t length(std::uint32_t);std::vector<std::uint16_t> region(std::uint32_t,std::uint32_t,std::uint32_t);
    ReferenceHandle escape(std::uint32_t);
    std::uint32_t borrowArray(ReferenceHandle,GuestArrayKind);
    std::uint32_t makeArray(GuestArrayKind,std::uint32_t);
    GuestArrayKind arrayKind(std::uint32_t) const;
    std::uint32_t arrayLength(std::uint32_t);
    std::vector<GuestArrayElement> arrayRegion(std::uint32_t,GuestArrayKind,std::uint32_t,std::uint32_t);
    void arraySetRegion(std::uint32_t,GuestArrayKind,std::uint32_t,std::span<const GuestArrayElement>);
    void arrayWriteBack(std::uint32_t,GuestArrayKind,std::span<const GuestArrayElement>);
    ReferenceHandle escapeArray(std::uint32_t,GuestArrayKind);
    std::size_t globalCount()const;std::size_t weakCount()const;std::size_t localCount()const;
    bool balanced()const{return !frame_depth_ && cleanup_ok_ && entries_.empty() && weak_created==weak_deleted &&
        global_created==global_deleted && local_created==local_deleted+local_escaped;}
    unsigned global_created=0,global_deleted=0,local_created=0,local_deleted=0,local_escaped=0,borrowed_retired=0,global_peak=0;
    unsigned weak_created=0,weak_deleted=0;
private:
    enum class Kind{Borrowed,Local,Global,Weak};
    static bool persistent(Kind kind) { return kind==Kind::Global || kind==Kind::Weak; }
    struct Entry{ReferenceHandle handle;Kind kind;std::optional<GuestArrayKind> array;unsigned frame_depth;};
    using Entries = std::map<std::uint32_t,Entry>;
    StringReferenceBackend& backend_;Entries entries_;
    std::uint32_t next_=0x31000001;
    unsigned frame_depth_=0;
    bool cleanup_ok_=true;
    Entries::iterator retireLocal(Entries::iterator entry) noexcept;
    Entry lookup(std::uint32_t)const;void capacity()const;
    std::uint32_t insert(ReferenceHandle,Kind,std::optional<GuestArrayKind> array={});
    Entry arrayEntry(std::uint32_t,GuestArrayKind)const;
};
class StringReferenceHost : public GuestJniHost {
public:
    explicit StringReferenceHost(ReferenceLedger& ledger):ledger_(ledger){}
    bool envAvailable()override{return true;}std::uint32_t version()override{return kJniVersion;}
    bool findClass()override{return false;}bool findMethod(bool)override{return false;}
    std::int32_t callInt(bool,std::int32_t,std::int32_t)override{return 0;}
    bool exceptionCheck()override{return false;}void exceptionClear()override{}
    bool newString(std::string_view)override{return false;}std::string_view stringValue()const override{return {};}
    bool stringReferencesEnabled()const override{return true;}
    std::uint32_t referenceClone(std::uint32_t t,bool g)override{return ledger_.clone(t,g);}
    void referenceDelete(std::uint32_t t,bool g)override{ledger_.erase(t,g);}
    bool weakReferencesEnabled()const override{return ledger_.supportsWeakReferences();}
    std::uint32_t referenceWeakNew(std::uint32_t t)override{return ledger_.makeWeak(t);}
    void referenceWeakDelete(std::uint32_t t)override{ledger_.eraseWeak(t);}
    bool referenceSame(std::uint32_t a,std::uint32_t b)override{return ledger_.same(a,b);}
    bool referencePushLocalFrame(std::uint32_t capacity) override { return ledger_.pushLocalFrame(capacity); }
    std::uint32_t referencePopLocalFrame(std::uint32_t result) override { return ledger_.popLocalFrame(result); }
    bool referenceEnsureLocalCapacity(std::uint32_t capacity) override { return ledger_.ensureLocalCapacity(capacity); }
    GuestReferenceType referenceType(std::uint32_t token) const override { return ledger_.type(token); }
    std::uint32_t referenceNewString(std::span<const std::uint16_t> u)override{return ledger_.make(u);}
    std::uint32_t referenceStringLength(std::uint32_t t)override{return ledger_.length(t);}
    std::vector<std::uint16_t> referenceStringRegion(std::uint32_t t,std::uint32_t a,std::uint32_t n)override{return ledger_.region(t,a,n);}
private:ReferenceLedger& ledger_;
};
}

namespace a32bridge {
class ArrayReferenceHost : public StringReferenceHost {
public:
 explicit ArrayReferenceHost(ReferenceLedger& l):StringReferenceHost(l),arrays_(l){}
 bool stringReferencesEnabled()const override{return false;}
 bool arrayRegionsEnabled()const override{return true;}
 std::uint32_t referenceClone(std::uint32_t t,bool g)override{if(g)throw std::invalid_argument("array_global_disabled");return arrays_.clone(t,false);}
 void referenceDelete(std::uint32_t t,bool g)override{if(g)throw std::invalid_argument("array_global_disabled");arrays_.erase(t,false);}
 std::uint32_t referenceArrayNew(GuestArrayKind k,std::uint32_t n)override{return arrays_.makeArray(k,n);}
 GuestArrayKind referenceArrayKind(std::uint32_t t)const override{return arrays_.arrayKind(t);}
 std::uint32_t referenceArrayLength(std::uint32_t t)override{return arrays_.arrayLength(t);}
 std::vector<GuestArrayElement> referenceArrayRegion(std::uint32_t t,GuestArrayKind k,std::uint32_t a,std::uint32_t n)override{return arrays_.arrayRegion(t,k,a,n);}
 void referenceArraySetRegion(std::uint32_t t,GuestArrayKind k,std::uint32_t a,std::span<const GuestArrayElement> u)override{arrays_.arraySetRegion(t,k,a,u);}
 void referenceArrayWriteBack(std::uint32_t t,GuestArrayKind k,std::span<const GuestArrayElement> u)override{arrays_.arrayWriteBack(t,k,u);}
private:ReferenceLedger& arrays_;
};
}
