#pragma once
#include <cstdint>

namespace Dynarmic::A32 { class IREmitter; }

namespace a32bridge {
using ProfileVisit=void (*)(std::uint64_t,std::uint64_t) noexcept;
using ProfileStatus=void (*)(std::uint64_t,std::uint64_t,std::uint64_t) noexcept;
using BufferBind=void (*)(std::uint64_t,std::uint64_t,std::uint64_t) noexcept;
void emitBufferBind(Dynarmic::A32::IREmitter& ir,BufferBind bind,std::uint64_t executor);
void emitProfileStatus(Dynarmic::A32::IREmitter& ir,ProfileStatus visit,
                       std::uint64_t executor,std::uint64_t index);
void emitProfileVisit(Dynarmic::A32::IREmitter& ir,ProfileVisit visit,
                      std::uint64_t executor,std::uint64_t index);
}
