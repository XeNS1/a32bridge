#include "relocation_tables.h"

#include <stdexcept>

namespace a32bridge {
namespace {
class SignedLeb32 {
public:
    explicit SignedLeb32(std::span<const std::uint8_t> input):remaining_(input) {}

    std::int64_t read() {
        std::int64_t value=0;
        for (unsigned shift=0;shift<35;shift+=7) {
            if (remaining_.empty()) throw std::invalid_argument("so_aps2_truncated");
            const auto byte=remaining_.front();
            remaining_=remaining_.subspan(1);
            value|=std::int64_t{byte&std::uint8_t{127}}<<shift;
            if (!(byte&128u)) {
                if (byte&64u) value-=std::int64_t{1}<<(shift+7);
                if (value<INT32_MIN || value>UINT32_MAX) throw std::invalid_argument("so_aps2_integer_range");
                return value;
            }
        }
        throw std::invalid_argument("so_aps2_integer_range");
    }
    bool empty() const { return remaining_.empty(); }
private:
    std::span<const std::uint8_t> remaining_;
};
}

std::vector<ElfRelocation> decodeAndroidRel32(std::span<const std::uint8_t> bytes,std::size_t limit) {
    if (bytes.size()<4 || bytes[0]!='A' || bytes[1]!='P' || bytes[2]!='S' || bytes[3]!='2')
        throw std::invalid_argument("so_aps2_magic");
    SignedLeb32 input(bytes.subspan(4));
    const auto count=input.read();
    auto offset=input.read();
    if (count<0 || static_cast<std::uint64_t>(count)>limit || offset<0)
        throw std::invalid_argument("so_aps2_header");
    std::vector<ElfRelocation> result;
    result.reserve(count);
    while (result.size()<static_cast<std::size_t>(count)) {
        const auto group_size=input.read(),flags=input.read();
        if (group_size<=0 || static_cast<std::uint64_t>(group_size)>static_cast<std::size_t>(count)-result.size())
            throw std::invalid_argument("so_aps2_group_size");
        // ARM32 REL uses the relocation site as its addend. APS2 groups here
        // can only share symbol info and/or the signed delta between offsets.
        if (flags<0 || flags>3) throw std::invalid_argument("so_aps2_rel_flags");
        const auto delta=(flags&2) ? input.read() : 0;
        const auto shared_info=(flags&1) ? input.read() : 0;
        for (std::int64_t index=0;index<group_size;++index) {
            offset+=(flags&2) ? delta : input.read();
            const auto info=(flags&1) ? shared_info : input.read();
            if (offset<0 || offset>UINT32_MAX || info<0) throw std::invalid_argument("so_aps2_entry_range");
            result.push_back({static_cast<std::uint32_t>(offset),static_cast<std::uint32_t>(info)});
        }
    }
    if (!input.empty()) throw std::invalid_argument("so_aps2_trailing_data");
    return result;
}

std::vector<std::uint32_t> decodeRelr32(std::span<const std::uint8_t> bytes,std::size_t limit) {
    if (bytes.size()%4) throw std::invalid_argument("so_relr_size");
    std::vector<std::uint32_t> result;
    std::uint64_t cursor=0;
    bool has_address=false;
    const auto append=[&](std::uint64_t offset) {
        if (offset>UINT32_MAX-3 || offset%4 || (!result.empty() && offset<=result.back()))
            throw std::invalid_argument("so_relr_offset");
        if (result.size()==limit) throw std::invalid_argument("so_relr_limit");
        result.push_back(static_cast<std::uint32_t>(offset));
    };
    for (std::size_t at=0;at<bytes.size();at+=4) {
        const auto word=std::uint32_t{bytes[at]}|(std::uint32_t{bytes[at+1]}<<8)|
            (std::uint32_t{bytes[at+2]}<<16)|(std::uint32_t{bytes[at+3]}<<24);
        if (!(word&1u)) {
            append(word);
            cursor=std::uint64_t{word}+4;
            has_address=true;
        } else {
            if (!has_address) throw std::invalid_argument("so_relr_bitmap_without_address");
            for (unsigned bit=1;bit<32;++bit)
                if (word&(1u<<bit)) append(cursor+(bit-1)*4);
            cursor+=31*4;
            if (cursor>(std::uint64_t{1}<<32)) throw std::invalid_argument("so_relr_offset");
        }
    }
    return result;
}
}
