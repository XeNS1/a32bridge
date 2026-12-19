#pragma once
#include <cstdint>
#include <string_view>

namespace a32bridge::armv7 {
// Linux ARM UAPI bit positions, independent of the ISA of the host compiler.
// Keep the ELF vector and legacy /proc/cpuinfo detection on the same model.
// No VFPv4, integer division, crypto or host-specific extensions are implied.
struct Capability {
    unsigned bit;
    std::string_view name;
};
inline constexpr Capability capabilities[]={
    {1,"half"}, {2,"thumb"}, {4,"fastmult"}, {6,"vfp"}, {12,"neon"},
    {13,"vfpv3"}, {15,"tls"}, {19,"vfpd32"}
};
inline constexpr std::uint32_t hwcap=[] {
    std::uint32_t mask=0;
    for (const auto feature:capabilities) mask|=std::uint32_t{1}<<feature.bit;
    return mask;
}();
}
