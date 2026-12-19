#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace a32bridge {
inline constexpr std::uint32_t kDtAndroidRel=0x6000000f,kDtAndroidRelsz=0x60000010;
inline constexpr std::uint32_t kDtRelr=36,kDtRelrsz=35,kDtRelrent=37;
inline constexpr std::uint32_t kDtAndroidRelr=0x6fffe000,kDtAndroidRelrsz=0x6fffe001,kDtAndroidRelrent=0x6fffe003;

struct ElfRelocation { std::uint32_t offset,info; };
std::vector<ElfRelocation> decodeAndroidRel32(std::span<const std::uint8_t> bytes,std::size_t limit);
std::vector<std::uint32_t> decodeRelr32(std::span<const std::uint8_t> bytes,std::size_t limit);
}
