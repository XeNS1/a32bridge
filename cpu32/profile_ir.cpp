#include "profile_ir.h"
#include "dynarmic/frontend/A32/a32_ir_emitter.h"
#include "dynarmic/frontend/A32/a32_types.h"

namespace a32bridge {
void emitBufferBind(Dynarmic::A32::IREmitter& ir,BufferBind bind,std::uint64_t executor) {
    using Dynarmic::A32::Reg;
    ir.CallHostFunction(bind,ir.Imm64(executor),ir.ZeroExtendWordToLong(ir.GetRegister(Reg::R0)),
        ir.Pack2x32To1x64(ir.GetRegister(Reg::R1),ir.GetRegister(Reg::R2)));
}
void emitProfileStatus(Dynarmic::A32::IREmitter& ir,ProfileStatus visit,
                       std::uint64_t executor,std::uint64_t index) {
    ir.CallHostFunction(visit,ir.Imm64(executor),ir.Imm64(index),
        ir.ZeroExtendWordToLong(ir.GetRegister(Dynarmic::A32::Reg::R0)));
}
void emitProfileVisit(Dynarmic::A32::IREmitter& ir,ProfileVisit visit,
                      std::uint64_t executor,std::uint64_t index) {
    ir.CallHostFunction(visit,ir.Imm64(executor),ir.Imm64(index));
}
}
