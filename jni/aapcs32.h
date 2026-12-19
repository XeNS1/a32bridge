#pragma once
#include "engine.h"
namespace a32bridge {
enum class ScalarKind { I32,I64,F32,F64 };
struct ScalarArgument {ScalarKind kind;std::uint64_t bits;};
struct Aapcs32Frame {std::vector<std::uint32_t> words;std::uint32_t stack_pointer;};
// Android armeabi-v7a base/softfp scalar convention only. No objects/aggregates/
// variadic/hardfp. Values are bit patterns, not host pointers or FP conversions.
Aapcs32Frame marshalJniBase32(std::uint32_t env,std::uint32_t klass,
    std::span<const ScalarArgument> arguments,std::uint32_t stack_top);
}
