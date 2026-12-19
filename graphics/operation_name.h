#pragma once
#include <array>
#include <cstdint>
#include <string_view>

namespace a32bridge::graphics {
inline constexpr std::uint32_t firstOp=0xa100,opRange=0x400;
// One table for dispatch, counters and post-mortem decoding. A rejected
// operation might have no current context or even no previous call.
inline std::string_view operationName(std::uint32_t tag) noexcept {
    static constexpr auto names=[] {
        std::array<std::string_view,opRange> result{};
#define A32_EGL(id,name) result.at(id-firstOp)=#name;
#define A32_SCALAR A32_EGL
#define A32_GLES A32_EGL
#define A32_GL1 A32_EGL
#define A32_ANDROID A32_EGL
#include "entries.inc"
#undef A32_EGL
#undef A32_SCALAR
#undef A32_GLES
#undef A32_GL1
#undef A32_ANDROID
        return result;
    }();
    const auto index=tag-firstOp;
    return index<names.size()?names[index]:std::string_view{};
}
}
