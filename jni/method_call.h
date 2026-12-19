#pragma once
#include <cstdint>
#include <string>

namespace a32bridge {
// A 32-bit pointer travels through Java long via either intptr_t or
// uintptr_t. Other high words do not describe an ARM32 pointer.
constexpr bool validGuestPointerLong(std::int64_t value) noexcept {
    return value!=0 && value>=INT32_MIN && value<=UINT32_MAX;
}

// The JNI table has three entries (variadic, V, A) for each result type.
// These are the virtual and static families implemented by AndroidProcess.
constexpr bool isJavaMethodCall(std::uint32_t slot) noexcept {
    return (slot>=34 && slot<=63) || (slot>=114 && slot<=143);
}
inline std::string javaMethodCallName(std::uint32_t slot) {
    if (!isJavaMethodCall(slot)) return {};
    const bool statik=slot>=114;
    const auto entry=slot-(statik?114:34);
    constexpr const char* types[]={"Object","Boolean","Byte","Char","Short","Int","Long","Float","Double","Void"};
    constexpr const char* suffix[]={"Method","MethodV","MethodA"};
    return std::string(statik?"CallStatic":"Call")+types[entry/3]+suffix[entry%3];
}
}
