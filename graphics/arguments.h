#pragma once
#include "guest_memory.h"
#include <algorithm>
#include <bit>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace a32bridge::graphics {
using Word=std::uint32_t;
static_assert(std::endian::native==std::endian::little);
inline void require(bool condition,const char* reason) {
    if (!condition) throw std::invalid_argument(reason);
}
constexpr std::size_t transferLimit=64u*1024*1024;
inline std::size_t product(std::size_t n,std::size_t unit,std::size_t cap=transferLimit) {
    require(!unit || n<=cap/unit,"transfer limit");
    return n*unit;
}
struct Arguments {
    std::array<Word,16>& regs;
    GuestMemory& memory;

    static Word add(Word base,std::size_t offset) {
        require(offset<=UINT32_MAX-base,"address overflow");
        return base+static_cast<Word>(offset);
    }
    // Only guest offsets and counts belong in a failure report. Never log
    // the bytes, a host pointer or a fragment of a guest string.
    [[noreturn]] static void rangeError(const char* check,Word address,std::size_t bytes,
                                        const GuestMemory::Fault* fault) {
        const char* kind=!address?"null":bytes>transferLimit?"limit":
                         std::uint64_t{address}+bytes>(std::uint64_t{1}<<32)?"overflow":
                         fault && fault->kind==GuestMemory::Fault::Protection?"protection":
                         fault && fault->kind==GuestMemory::Fault::Backing?"backing":"unmapped";
        char message[128];
        std::snprintf(message,sizeof(message),"%s %s addr=0x%08x bytes=%zu first=0x%08x",
                      check,kind,address,bytes,fault?fault->address:address);
        throw std::invalid_argument(message);
    }
    void readable(Word p,std::size_t size) const {
        GuestMemory::Fault fault;
        if (size && (!p || size>transferLimit || !memory.access(p,size,Read,&fault)))
            rangeError("guest read range",p,size,p && size<=transferLimit?&fault:nullptr);
    }
    void writable(Word p,std::size_t size) const {
        GuestMemory::Fault fault;
        if (size && (!p || size>transferLimit || !memory.access(p,size,Write,&fault)))
            rangeError("guest write range",p,size,p && size<=transferLimit?&fault:nullptr);
    }
    template<class T> void read(Word p,T* dest,std::size_t count) const {
        static_assert(std::is_trivially_copyable_v<T> && !std::is_pointer_v<T>);
        const auto bytes=product(count,sizeof(T));
        GuestMemory::Fault fault;
        if (bytes && (!p || !memory.read(p,{reinterpret_cast<std::uint8_t*>(dest),bytes},Read,&fault)))
            rangeError("guest read",p,bytes,p?&fault:nullptr);
    }
    template<class T> T load(Word p) const {
        T value{};
        read(p,&value,1);
        return value;
    }
    template<class T> std::vector<T> array(Word p,std::size_t count) const {
        if (count>transferLimit/sizeof(T)) throw std::invalid_argument("array limit");
        if (!count) return {};
        readable(p,count*sizeof(T));
        std::vector<T> out(count);
        read(p,out.data(),count);
        return out;
    }
    template<class T> void write(Word p,const T* source,std::size_t count) const {
        static_assert(std::is_trivially_copyable_v<T> && !std::is_pointer_v<T>);
        const auto bytes=product(count,sizeof(T));
        GuestMemory::Fault fault;
        if (bytes && (!p || !memory.write(p,{reinterpret_cast<const std::uint8_t*>(source),bytes},&fault)))
            rangeError("guest write",p,bytes,p?&fault:nullptr);
    }
    template<class T> void store(Word p,T value) const { write(p,&value,1); }
    std::string string(Word p,std::size_t limit=4096) const {
        std::string result;
        std::array<char,256> part;
        while (result.size()<limit) {
            const auto take=std::min({part.size(),limit-result.size(),std::size_t(kGuestPageSize-p%kGuestPageSize)});
            read(p,part.data(),take);
            if (const auto* end=static_cast<const char*>(std::memchr(part.data(),0,take))) {
                result.append(part.data(),end-part.data());
                return result;
            }
            result.append(part.data(),take);
            p=add(p,take);
        }
        throw std::invalid_argument("unterminated guest string");
    }
    Word operator[](std::size_t i) const {
        if (i<4) return regs[i];
        require(!(regs[13]&3) && i<16,"AAPCS stack");
        return load<Word>(add(regs[13],(i-4)*4));
    }
    // AAPCS32 double-word parameters start at an even register or stack slot.
    std::uint64_t doubleWord(std::size_t slot) const {
        require(slot<15 && !(slot&1),"AAPCS double word alignment");
        return (*this)[slot] | (std::uint64_t{(*this)[slot+1]}<<32);
    }
    template<class T> T scalar(std::size_t i) const {
        static_assert(std::is_arithmetic_v<T> && sizeof(T)<=4);
        if constexpr (std::is_same_v<T,float>) return std::bit_cast<float>((*this)[i]);
        else return static_cast<T>((*this)[i]);
    }
    template<class R,class... T,std::size_t... I>
    Word invoke(R(*fn)(T...),std::index_sequence<I...>) const {
        if constexpr (std::is_void_v<R>) {
            fn(scalar<T>(I)...);
            return 0;
        } else {
            static_assert(std::is_integral_v<R> && sizeof(R)<=4);
            return static_cast<Word>(fn(scalar<T>(I)...));
        }
    }
    template<class R,class... T> Word invoke(R(*fn)(T...)) const {
        return invoke(fn,std::index_sequence_for<T...>{});
    }
};
}
