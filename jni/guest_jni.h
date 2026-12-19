#pragma once
#include "engine.h"
#include <stdexcept>
#include <string_view>
namespace a32bridge {
constexpr std::uint32_t kJniEnv=0x40000000,kJniVm=0x40000020;
constexpr std::uint32_t kEnvTable=0x40000100,kVmTable=0x40000800;
constexpr std::uint32_t kJniStubs=0x40001000,kVmStubs=0x40001800;
constexpr std::uint32_t kClassToken=0x10001,kMixToken=0x20001,kFailToken=0x20002,kStringToken=0x30001;
constexpr std::uint32_t kJniVersion=0x10006;
constexpr std::uint32_t kRegisteredClassToken=0x10002;
enum class GuestArrayKind { Boolean, Byte, Char, Short, Int, Long, Float, Double };
using GuestArrayElement = std::uint64_t;
inline constexpr std::array<std::uint32_t,8> kGuestArrayWidths{1,1,2,2,4,8,4,8};
constexpr std::uint32_t guestArrayWidth(GuestArrayKind kind) {
    return kGuestArrayWidths.at(static_cast<std::size_t>(kind));
}
enum class GuestReferenceType : std::uint32_t { Invalid = 0, Local = 1, Global = 2, WeakGlobal = 3 };
enum class StaticScalarKind { Boolean, Byte, Char, Short, Int, Long, Float, Double, Void };
struct StaticScalarMethod { std::string_view name,signature; };
inline constexpr std::array<StaticScalarMethod,9> kStaticScalarMethods{{
    {"scalarBoolean","(JFD)Z"}, {"scalarByte","(JFD)B"}, {"scalarChar","(JFD)C"}, {"scalarShort","(JFD)S"},
    {}, {"scalarLong","(JFD)J"}, {"scalarFloat","(JFD)F"}, {"scalarDouble","(JFD)D"}, {"scalarVoid","(JFD)V"}
}};
constexpr std::uint32_t kArrayElementLimit=64;
enum class NativeMethodKind { Mix, Constant, LongMix, IntSpill, FloatEcho, DoubleEcho, StringCopy, ByteCopy, IntCopy, IntPatch };
struct GuestNativeMethod { NativeMethodKind kind;std::uint32_t address; };
struct AllowedNativeMethod { NativeMethodKind kind;const char* name;const char* signature;std::uint32_t address; };
struct RegistrationPolicy {
    std::uint32_t mix=0,constant=0;
    std::span<const AllowedNativeMethod> methods{};
    const char* class_name="org/a32bridge/runtimeprobe/RegisteredGuest";
    std::uint32_t class_token=kRegisteredClassToken;
};
// Host implementation owns actual JNI references on its current Java thread.
// Only these typed operations cross the CPU boundary; no host pointers do.
class GuestJniHost {
public:
    virtual ~GuestJniHost()=default;
    virtual bool envAvailable()=0;
    virtual std::uint32_t version()=0;
    virtual bool findClass()=0;
    virtual bool findMethod(bool failure)=0;
    virtual std::int32_t callInt(bool failure,std::int32_t a,std::int32_t b)=0;
    virtual bool findStaticScalar(StaticScalarKind) { return false; }
    virtual std::uint64_t callStaticScalar(StaticScalarKind,std::int64_t,float,double) {
        throw std::invalid_argument("jni_static_scalar_disabled");
    }
    virtual bool exceptionCheck()=0;
    virtual void exceptionClear()=0;
    virtual bool newString(std::string_view ascii)=0;
    virtual std::string_view stringValue() const=0;
    virtual bool findRegistrationClass() { return false; }
    virtual std::int32_t registerNatives(std::span<const GuestNativeMethod>) { return -1; }
    virtual std::int32_t unregisterNatives() { return -1; }
    virtual bool stringReferencesEnabled() const { return false; }
    virtual bool arrayRegionsEnabled() const { return false; }
    virtual std::uint32_t referenceArrayNew(GuestArrayKind,std::uint32_t) { return 0; }
    virtual GuestArrayKind referenceArrayKind(std::uint32_t) const { throw std::invalid_argument("reference_not_array"); }
    virtual std::uint32_t referenceArrayLength(std::uint32_t) { return 0; }
    virtual std::vector<GuestArrayElement> referenceArrayRegion(std::uint32_t,GuestArrayKind,std::uint32_t,std::uint32_t) { return {}; }
    virtual void referenceArraySetRegion(std::uint32_t,GuestArrayKind,std::uint32_t,std::span<const GuestArrayElement>) {}
    virtual void referenceArrayWriteBack(std::uint32_t,GuestArrayKind,std::span<const GuestArrayElement>) {}

    virtual std::uint32_t referenceClone(std::uint32_t,bool) { return 0; }
    virtual void referenceDelete(std::uint32_t,bool) {}
    virtual bool weakReferencesEnabled() const { return false; }
    virtual std::uint32_t referenceWeakNew(std::uint32_t) { return 0; }
    virtual void referenceWeakDelete(std::uint32_t) {}
    virtual bool referenceSame(std::uint32_t,std::uint32_t) { return false; }
    virtual bool referencePushLocalFrame(std::uint32_t) { return false; }
    virtual std::uint32_t referencePopLocalFrame(std::uint32_t) { return 0; }
    virtual bool referenceEnsureLocalCapacity(std::uint32_t) { return false; }
    virtual GuestReferenceType referenceType(std::uint32_t) const { return GuestReferenceType::Invalid; }
    virtual std::uint32_t referenceNewString(std::span<const std::uint16_t>) { return 0; }
    virtual std::uint32_t referenceStringLength(std::uint32_t) { return 0; }
    virtual std::vector<std::uint16_t> referenceStringRegion(std::uint32_t,std::uint32_t,std::uint32_t) { return {}; }
};
// Shared table layout for standalone library calls and ELF processes.
void installJniTables(GuestMemory& memory);
class GuestJni final : public GuestCallBridge {
public:
    explicit GuestJni(GuestJniHost& host,const RegistrationPolicy* policy=nullptr):host_(host),policy_(policy) {}
    void install(GuestMemory& memory);
    bool dispatch(std::uint32_t immediate,std::array<std::uint32_t,16>& registers,GuestMemory& memory) override;
    void finishCall(GuestMemory& memory) noexcept override;
    std::array<std::uint32_t,64> calls{};
    std::size_t call_count=0;
    const char* error="none";
    std::uint32_t last_slot=0;
    void resetTrace() { call_count=0;error="none";last_slot=0; }
private:
    GuestJniHost& host_;
    const RegistrationPolicy* policy_;
    bool registration_class_live_=false;
    bool class_live_=false,mix_live_=false,fail_live_=false,string_live_=false;
    std::array<bool,kStaticScalarMethods.size()> static_scalar_live_{};
    enum class CopyKind { Utf16String, ModifiedUtf8String, PrimitiveArray };
    struct GuestCopy {
        std::uint32_t owner;
        CopyKind kind;
        GuestArrayKind element_kind{};
        std::uint32_t length=0;
        bool critical=false;
    };
    std::array<GuestCopy,32> copies_{};
    std::size_t next_copy_=0;
    std::size_t critical_copies_=0;
    GuestCopy* findCopy(std::uint32_t address) noexcept;
    std::uint32_t publishCopy(GuestMemory&,std::span<const std::uint8_t>,std::uint32_t is_copy,GuestCopy copy);
    bool reject(const char* why) { error=why;return false; }
};
}
