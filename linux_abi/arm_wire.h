#pragma once

#include <array>
#include <cstdint>
#include <span>

namespace a32bridge::arm_wire {
template<std::size_t Width,std::size_t Count>
std::array<std::uint8_t,Width*Count> packWords(const std::array<std::uint64_t,Count>& values) {
    std::array<std::uint8_t,Width*Count> bytes{};
    for (std::size_t index=0;index<Count;++index) {
        for (std::size_t offset=0;offset<Width;++offset)
            bytes[index*Width+offset]=static_cast<std::uint8_t>(values[index]>>(offset*8));
    }
    return bytes;
}

inline std::uint64_t unpackWord(std::span<const std::uint8_t> bytes) {
    std::uint64_t value=0;
    for (std::size_t index=0;index<bytes.size();++index) value|=std::uint64_t{bytes[index]}<<(8*index);
    return value;
}
}
