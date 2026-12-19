#include "aapcs32.h"
#include <stdexcept>
namespace a32bridge {
Aapcs32Frame marshalJniBase32(std::uint32_t env,std::uint32_t klass,
        std::span<const ScalarArgument> arguments,std::uint32_t top){
    if(!env || !klass || top%8 || top<16 || arguments.size()>10)
        throw std::invalid_argument("Invalid JNI AAPCS frame");
    Aapcs32Frame frame{{env,klass},top};
    for(const auto& arg:arguments){
        const bool wide=arg.kind==ScalarKind::I64 || arg.kind==ScalarKind::F64;
        if(!wide && arg.kind!=ScalarKind::I32 && arg.kind!=ScalarKind::F32)
            throw std::invalid_argument("Unsupported JNI scalar kind");
        if(!wide && arg.bits>0xffffffffu)throw std::invalid_argument("JNI scalar width mismatch");
        // A 64-bit value starts in an even core register or an 8-byte stack slot.
        if(wide && frame.words.size()%2)frame.words.push_back(0);
        frame.words.push_back(static_cast<std::uint32_t>(arg.bits));
        if(wide)frame.words.push_back(static_cast<std::uint32_t>(arg.bits>>32));
        if(frame.words.size()>kMaxCallWords)throw std::invalid_argument("JNI frame word limit");
    }
    const auto spill=frame.words.size()>4?(frame.words.size()-4)*4:0;
    const auto reservation=(spill+7)&~std::size_t{7};
    if(reservation>top-16)throw std::invalid_argument("JNI stack reservation underflow");
    frame.stack_pointer=top-static_cast<std::uint32_t>(reservation);return frame;
}
}
