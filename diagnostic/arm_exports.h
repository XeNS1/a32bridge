#pragma once
#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstring>
#include <elf.h>
#include <span>
#include <string_view>

// Read only named, defined functions in executable file-backed ARM32 segments.
// No relocations, guest execution or dependence on a particular load address.
// Images without section headers can still run, just without entry counters.
namespace a32bridge::diagnostic {
class ArmExports {
    std::span<const std::uint8_t> file_;
    bool range(std::size_t start,std::size_t size) const noexcept {
        return start<=file_.size() && size<=file_.size()-start;
    }
    template<class T> T item(std::size_t offset) const noexcept {
        T result{};
        if (range(offset,sizeof(T))) std::memcpy(&result,file_.data()+offset,sizeof(T));
        return result;
    }
public:
    explicit ArmExports(std::span<const std::uint8_t> file):file_(file) {}
    template<class Select,class Add>
    bool visit(Select select,Add add) const {
        const auto h=item<Elf32_Ehdr>(0);
        if (std::endian::native!=std::endian::little ||
            std::memcmp(h.e_ident,ELFMAG,SELFMAG) || h.e_ident[EI_CLASS]!=ELFCLASS32 ||
            h.e_ident[EI_DATA]!=ELFDATA2LSB || h.e_machine!=EM_ARM || h.e_type!=ET_DYN ||
            h.e_ehsize!=sizeof h || !h.e_phnum || h.e_phnum>128 || !h.e_shnum || h.e_shnum>4096 ||
            h.e_phentsize!=sizeof(Elf32_Phdr) || h.e_shentsize!=sizeof(Elf32_Shdr) ||
            !range(h.e_phoff,h.e_phnum*sizeof(Elf32_Phdr)) ||
            !range(h.e_shoff,h.e_shnum*sizeof(Elf32_Shdr))) return false;
        const auto section=[&](std::size_t i){ return item<Elf32_Shdr>(h.e_shoff+i*sizeof(Elf32_Shdr)); };
        Elf32_Shdr table{};
        for (unsigned i=1;i<h.e_shnum;++i) {
            const auto sh=section(i);
            if (sh.sh_type!=SHT_DYNSYM) continue;
            if (table.sh_type==SHT_DYNSYM) return false;
            table=sh;
        }
        if (!table.sh_link || table.sh_link>=h.e_shnum || table.sh_entsize!=sizeof(Elf32_Sym) ||
            table.sh_size%sizeof(Elf32_Sym) || table.sh_size/sizeof(Elf32_Sym)>262144 ||
            !range(table.sh_offset,table.sh_size)) return false;
        const auto names=section(table.sh_link);
        if (names.sh_type!=SHT_STRTAB || !range(names.sh_offset,names.sh_size)) return false;
        const auto* text=reinterpret_cast<const char*>(file_.data()+names.sh_offset);
        for (std::size_t i=0;i<table.sh_size;i+=sizeof(Elf32_Sym)) {
            const auto symbol=item<Elf32_Sym>(table.sh_offset+i);
            if (ELF32_ST_TYPE(symbol.st_info)!=STT_FUNC || symbol.st_shndx==SHN_UNDEF ||
                symbol.st_shndx>=h.e_shnum || symbol.st_name>=names.sh_size) continue;
            const auto* p=text+symbol.st_name;
            const auto n=std::min<std::size_t>(names.sh_size-symbol.st_name,256);
            const auto* end=static_cast<const char*>(std::memchr(p,0,n));
            if (!end || end==p) continue;
            const auto label=select(std::string_view(p,static_cast<std::size_t>(end-p)));
            if (label.empty()) continue;
            const auto pc=symbol.st_value&~1u;
            const auto thumb=symbol.st_value&1u;
            for (unsigned j=0;j<h.e_phnum;++j) {
                const auto segment=item<Elf32_Phdr>(h.e_phoff+j*sizeof(Elf32_Phdr));
                if (segment.p_type!=PT_LOAD || !(segment.p_flags&PF_X) || pc<segment.p_vaddr ||
                    segment.p_filesz>segment.p_memsz || !range(segment.p_offset,segment.p_filesz)) continue;
                const auto delta=pc-segment.p_vaddr;
                if (delta>=segment.p_filesz || segment.p_filesz-delta<(thumb?2u:4u)) continue;
                const auto offset=std::uint64_t{segment.p_offset}+delta;
                if (offset>UINT32_MAX || (offset&(thumb?1u:3u))) continue;
                if (!add(static_cast<std::uint32_t>(offset)|thumb,label)) return false;
                break;
            }
        }
        return true;
    }
};
}
