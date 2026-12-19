#include "shared_object.h"
#include "relocation_tables.h"
#include <algorithm>
#include <array>
#include <elf.h>
#include <set>
#include <stdexcept>

namespace a32bridge {
namespace {
void require(bool ok,const char* why) { if (!ok) throw std::invalid_argument(why); }
std::uint16_t u16(std::span<const std::uint8_t> f,std::size_t at) {
    require(at<=f.size() && f.size()-at>=2,"so_file_read_bounds");
    return f[at] | (std::uint16_t{f[at+1]}<<8);
}
std::uint32_t u32(std::span<const std::uint8_t> f,std::size_t at) {
    return u16(f,at) | (std::uint32_t{u16(f,at+2)}<<16);
}
struct Segment { std::uint32_t offset,address,filesz,memsz,flags; };
struct Symbol {
    std::string name;
    std::uint32_t value,size;
    std::uint8_t info,other;
    std::uint16_t section;
    std::uint32_t address=0;
    std::uint8_t type() const { return ELF32_ST_TYPE(info); }
    std::uint8_t bind() const { return ELF32_ST_BIND(info); }
    std::uint8_t visibility() const { return other&3u; }
};
struct Relocation { std::uint32_t address,addend,type,symbol; };
struct HookTable { std::uint32_t function=0, array=0, count=0; };
struct Object {
    std::uint32_t bias;
    std::string soname;
    std::vector<std::string> needed;
    std::vector<Symbol> symbols;
    std::map<std::string,std::uint32_t,std::less<>> exports;
    std::vector<Relocation> relocations;
    std::vector<Segment> relro;
    HookTable init,fini;
};
constexpr std::uint32_t maxSymbols=4096;
constexpr std::size_t kMaxRelocations=4096;
constexpr std::uint32_t kModuleStride=16*1024*1024;
constexpr std::size_t kMaxLibraries=16;
bool validLibraryName(std::string_view name) {
    return !name.empty() && name!="." && name!=".." && name.find('/')==std::string_view::npos &&
        name.find('\0')==std::string_view::npos && name.size()<=255;
}
bool segmentContains(const Segment& segment,std::uint64_t address,std::uint64_t length) {
    return address>=segment.address && address+length<=std::uint64_t{segment.address}+segment.memsz;
}
}
std::uint32_t LoadedSharedObject::function(const std::string& name) const {
    const auto it=exports.find(name);
    require(it!=exports.end() && it->second.type==2,"so_exported_function_missing");
    const auto address=it->second.address;
    require((address&1) || address%4==0,"so_function_alignment");
    require(memory.access(address&~1u,(address&1)?2:4,Read|Execute),"so_function_not_executable");
    return address;
}
namespace {
Object parseObject(std::span<const std::uint8_t> f,std::uint32_t bias,bool group,LoadedSharedObject& image) {
    require(f.size()>=52 && f.size()<=4*1024*1024,"so_file_size");
    require(f[0]==0x7f && f[1]=='E' && f[2]=='L' && f[3]=='F',"so_magic");
    require(f[4]==1 && f[5]==1 && f[6]==1 && (f[7]==0 || f[7]==3),"so_encoding");
    require(u16(f,16)==3 && u16(f,18)==40 && u32(f,20)==1,"so_requires_arm_et_dyn");
    require(u32(f,24)==0,"so_executable_entry_unsupported");
    const auto flags=u32(f,36);
    require((flags&0xff000000u)==0x05000000u && (flags&0x00ffffffu&~0x200u)==0,"so_requires_eabi5_softfp");
    require(u16(f,40)==52 && u16(f,42)==32,"so_header_sizes");
    require(bias>=0x01000000 && bias<=0x30000000 && bias%kGuestPageSize==0,"so_load_bias_invalid");
    const auto phoff=u32(f,28); const auto phnum=u16(f,44);
    require(phnum && phnum<=32 && phoff>=52 && std::uint64_t{phoff}+phnum*32<=f.size(),"so_phdr_bounds");
    std::vector<Segment> loads,relro;
    Segment dynamic{}; bool hasDynamic=false;
    for (std::uint32_t i=0;i<phnum;++i) {
        const auto at=phoff+i*32; const auto type=u32(f,at);
        require(type!=3 && type!=7,"so_interpreter_or_tls_unsupported");
        if (type==0x6474e551) require(!(u32(f,at+24)&Execute),"so_executable_stack");
        if (type!=1 && type!=2 && type!=0x6474e552) continue;
        Segment s{u32(f,at+4),u32(f,at+8),u32(f,at+16),u32(f,at+20),u32(f,at+24)};
        require(s.filesz<=s.memsz && std::uint64_t{s.offset}+s.filesz<=f.size(),"so_segment_file_bounds");
        require(std::uint64_t{bias}+s.address+s.memsz<=(group?bias+kModuleStride:0x50000000),"so_segment_address_bounds");
        if (type==2) {
            require(!hasDynamic && s.filesz>=8 && s.filesz<=32768 && s.filesz%8==0,"so_dynamic_segment");
            dynamic=s;hasDynamic=true;
        } else if (type==0x6474e552) { if (s.memsz) relro.push_back(s); }
        else {
            const auto alignment=u32(f,at+28);
            require((alignment<=1 || (alignment&(alignment-1))==0)
                && (alignment<=1 || s.address%alignment==s.offset%alignment)
                && (alignment<=1 || bias%alignment==0)
                && s.address%kGuestPageSize==s.offset%kGuestPageSize,"so_segment_alignment");
            require(s.flags<=7 && (s.flags&Read) && (s.flags&(Write|Execute))!=(Write|Execute),"so_segment_permissions");
            if (s.memsz) loads.push_back(s);
        }
    }
    require(!loads.empty() && hasDynamic,"so_load_or_dynamic_missing");
    Object object{};object.bias=bias;
    std::uint64_t previousEnd=0,mapped=0;
    for (const auto& s:loads) {
        const auto address=bias+s.address; const auto base=address&~(kGuestPageSize-1);
        const auto end=(std::uint64_t{address}+s.memsz+kGuestPageSize-1)&~std::uint64_t{kGuestPageSize-1};
        require(base>=previousEnd && end-base<=8*1024*1024,"so_segment_overlap_or_limit");
        mapped+=end-base;
        require(mapped<=8*1024*1024,"so_segment_overlap_or_limit");
        previousEnd=end;
        image.memory.map(base,static_cast<std::uint32_t>(end-base),static_cast<std::uint8_t>(s.flags));
        image.memory.initialize(address,f.subspan(s.offset,s.filesz));
        image.bss_bytes+=s.memsz-s.filesz;
    }
    image.load_segments+=static_cast<std::uint32_t>(loads.size());
    // Metadata must refer to actual file-backed PT_LOAD bytes, never page padding/BSS.
    const auto fileOffset=[&](std::uint64_t address,std::uint64_t length)->std::size_t {
        for (const auto& s:loads)
            if (address>=s.address && address+length>=address && address+length<=std::uint64_t{s.address}+s.filesz)
                return static_cast<std::size_t>(s.offset+address-s.address);
        throw std::invalid_argument("so_metadata_not_file_backed");
    };
    const auto word=[&](std::uint64_t address) { return u32(f,fileOffset(address,4)); };
    require(fileOffset(dynamic.address,dynamic.filesz)==dynamic.offset,"so_dynamic_file_mapping");
    std::map<std::uint32_t,std::uint32_t> tags;
    std::vector<std::uint32_t> needed_offsets;
    bool terminated=false;
    for (std::uint32_t i=0;i<dynamic.filesz;i+=8) {
        const auto tag=u32(f,dynamic.offset+i),value=u32(f,dynamic.offset+i+4);
        if (tag==0) { terminated=true;continue; }
        require(!terminated,"so_dynamic_after_null");
        if (tag==DT_NEEDED && group) {
            require(needed_offsets.size()<kMaxLibraries,"so_dependency_limit");
            needed_offsets.push_back(value);
            continue;
        }
        switch (tag) {
        case 2:case 3:case 4:case 5:case 6:case 10:case 11:case 14:
        case 17:case 18:case 19:case 20:case 23:case 24:case 30:
        case 0x6ffffef5:case 0x6ffffffa:case 0x6ffffffb:break;
        case kDtAndroidRel:case kDtAndroidRelsz:
        case kDtRelr:case kDtRelrsz:case kDtRelrent:
        case kDtAndroidRelr:case kDtAndroidRelrsz:case kDtAndroidRelrent:break;
        case DT_INIT:case DT_FINI:case DT_INIT_ARRAY:case DT_FINI_ARRAY:case DT_INIT_ARRAYSZ:case DT_FINI_ARRAYSZ:
            require(group,"so_dynamic_feature_unsupported");
            break;
        default:throw std::invalid_argument("so_dynamic_feature_unsupported");
        }
        require(tags.emplace(tag,value).second,"so_duplicate_dynamic_tag");
    }
    require(terminated,"so_dynamic_unterminated");
    require(tags.contains(5) && tags.contains(6) && tags.contains(10) && tags[11]==16,"so_symbol_metadata_missing");
    require(tags[10]>0 && tags[10]<=65536,"so_string_table_size");
    require((tags[30]&~8u)==0 && (tags[0x6ffffffb]&~1u)==0,"so_dynamic_flags_unsupported");
    const auto strbase=fileOffset(tags[5],tags[10]);
    const auto stringAt=[&](std::uint32_t offset) {
        require(offset<tags[10],"so_string_offset");
        std::string name;
        for (auto at=strbase+offset;at<strbase+tags[10];++at) {
            if (!f[at]) return name;
            require(name.size()<255,"so_symbol_name_too_long");name.push_back(static_cast<char>(f[at]));
        }
        throw std::invalid_argument("so_string_unterminated");
    };
    if (tags.contains(DT_SONAME)) object.soname=stringAt(tags[DT_SONAME]);
    for (const auto offset:needed_offsets) {
        auto name=stringAt(offset);
        require(validLibraryName(name),"so_dependency_name_invalid");
        object.needed.push_back(std::move(name));
    }
    if (tags.contains(3)) {
        require(std::any_of(loads.begin(),loads.end(),[&](const Segment& s){return segmentContains(s,tags[3],4);}),
                "so_pltgot_unmapped");
    }
    if (group) {
        const auto readHooks=[&](std::uint32_t direct,std::uint32_t array,std::uint32_t size) {
            HookTable hooks{};
            if (const auto offset=tags[direct]) {
                const auto address=offset&~1u;
                const auto width=offset&1u?2u:4u;
                require(address%width==0 && std::any_of(loads.begin(),loads.end(),[&](const Segment& s){
                    return (s.flags&Execute) && segmentContains(s,address,width);
                }),"so_hook_function_invalid");
                hooks.function=bias+offset;
            }
            require(tags.contains(array)==tags.contains(size),"so_hook_array_tags_incomplete");
            if (tags.contains(array)) {
                const auto length=tags[size],offset=tags[array];
                require(length%4==0 && length<=64*4 && offset%4==0,"so_hook_array_size");
                if (length) {
                    require(std::any_of(loads.begin(),loads.end(),[&](const Segment& s){
                        return segmentContains(s,offset,length);
                    }),"so_hook_array_unmapped");
                    hooks.array=bias+offset;
                    hooks.count=length/4;
                }
            }
            return hooks;
        };
        object.init=readHooks(DT_INIT,DT_INIT_ARRAY,DT_INIT_ARRAYSZ);
        object.fini=readHooks(DT_FINI,DT_FINI_ARRAY,DT_FINI_ARRAYSZ);
    }
    std::uint32_t count=0;
    if (tags.contains(4)) {
        const auto address=tags[4];const auto buckets=word(address);count=word(std::uint64_t{address}+4);
        require(buckets && buckets<=maxSymbols && count && count<=maxSymbols,"so_sysv_hash_size");
        fileOffset(address,8+std::uint64_t{buckets+count}*4);
        for (std::uint32_t i=0;i<buckets+count;++i)
            require(word(std::uint64_t{address}+8+i*4)<count,"so_sysv_hash_index");
    }
    if (tags.contains(0x6ffffef5)) {
        const auto address=tags[0x6ffffef5];const auto buckets=word(address);
        const auto first=word(std::uint64_t{address}+4),bloom=word(std::uint64_t{address}+8);
        require(buckets && buckets<=maxSymbols && first>0 && first<=maxSymbols && bloom && bloom<=maxSymbols
            && !(bloom&(bloom-1)) && word(std::uint64_t{address}+12)<32,"so_gnu_hash_size");
        const auto bucketbase=std::uint64_t{address}+16+std::uint64_t{bloom}*4;
        fileOffset(address,16+std::uint64_t{bloom+buckets}*4);
        const auto chainbase=bucketbase+std::uint64_t{buckets}*4;
        auto gnuCount=first;
        std::uint32_t steps=0;
        for (std::uint32_t i=0;i<buckets;++i) {
            auto symbol=word(bucketbase+i*4);if (!symbol) continue;
            require(symbol>=first && symbol<maxSymbols,"so_gnu_hash_bucket");
            for (;;) {
                require(++steps<=maxSymbols,"so_gnu_hash_traversal_limit");
                require(symbol<maxSymbols,"so_gnu_hash_unterminated");
                const auto hash=word(chainbase+std::uint64_t{symbol-first}*4);
                gnuCount=std::max(gnuCount,symbol+1);++symbol;
                if (hash&1) break;
            }
        }
        require(!count || count==gnuCount,"so_hash_symbol_count_mismatch");count=gnuCount;
    }
    require(count>0,"so_hash_missing");
    const auto symbase=fileOffset(tags[6],std::uint64_t{count}*16);
    auto& symbols=object.symbols;
    for (std::uint32_t i=0;i<count;++i) {
        const auto at=symbase+i*16;
        symbols.push_back({stringAt(u32(f,at)),u32(f,at+4),u32(f,at+8),f[at+12],f[at+13],u16(f,at+14)});
    }
    require(symbols[0].name.empty() && !symbols[0].value && !symbols[0].size && !symbols[0].info
        && !symbols[0].other && !symbols[0].section,"so_null_symbol");
    for (std::uint32_t i=1;i<count;++i) {
        auto& s=symbols[i];
        const auto type=s.type();
        if (!s.section) {
            require(s.name.empty() || (group && (s.bind()==STB_GLOBAL || s.bind()==STB_WEAK) &&
                s.visibility()==STV_DEFAULT && (type==STT_NOTYPE || type==STT_OBJECT || type==STT_FUNC)),
                "so_import_unsupported");
            continue;
        }
        require(s.section<SHN_LORESERVE && (type==STT_OBJECT || type==STT_FUNC) && s.bind()<=STB_WEAK,
                "so_import_or_symbol_type_unsupported");
        const auto physical=s.value&(type==STT_FUNC?~1u:~0u);
        require(std::any_of(loads.begin(),loads.end(),[&](const Segment& segment){
            return segmentContains(segment,physical,std::max(s.size,1u)) &&
                (type!=STT_FUNC || (segment.flags&Execute));
        }),"so_symbol_unmapped");
        s.address=bias+s.value;
        if (s.bind()==STB_LOCAL || s.visibility()==STV_INTERNAL || s.visibility()==STV_HIDDEN) continue;
        require((s.other&~3u)==0,"so_symbol_visibility_unsupported");
        require(!s.name.empty() && object.exports.emplace(s.name,i).second,"so_export_name_invalid");
    }
    auto& relocations=object.relocations;
    std::set<std::uint32_t> targets;
    const auto addRelocation=[&](std::uint32_t offset,std::uint32_t info,bool plt) {
        const auto type=info&255,symbol=info>>8;
        require(relocations.size()<kMaxRelocations,"so_relocation_table_size");
        require((plt && type==R_ARM_JUMP_SLOT) ||
            (!plt && (type==R_ARM_ABS32 || type==R_ARM_GLOB_DAT || type==R_ARM_RELATIVE)),"so_relocation_type_unsupported");
        const auto target=bias+offset;
        require(target%4==0 && std::any_of(loads.begin(),loads.end(),[&](const Segment& s){
            return (s.flags&Write) && segmentContains(s,offset,4);
        }),"so_relocation_target_invalid");
        require(targets.insert(target).second,"so_duplicate_relocation_target");
        std::array<std::uint8_t,4> bytes{};
        require(image.memory.read(target,bytes),"so_relocation_target_invalid");
        if (type==R_ARM_RELATIVE) require(symbol==0,"so_relative_symbol_unsupported");
        else require(symbol>0 && symbol<symbols.size(),"so_relocation_symbol_index");
        relocations.push_back({target,u32(bytes,0),type,symbol});
    };
    const auto relocate=[&](std::uint32_t address,std::uint32_t length,bool plt) {
        require(length%8==0 && length/8<=kMaxRelocations-relocations.size(),"so_relocation_table_size");
        const auto base=fileOffset(address,length);
        for (std::uint32_t i=0;i<length;i+=8) addRelocation(u32(f,base+i),u32(f,base+i+4),plt);
    };
    require(tags.contains(17)==tags.contains(18),"so_rel_tags_incomplete");
    if (tags.contains(17)) { require(tags[19]==8,"so_rel_entry_size");relocate(tags[17],tags[18],false); }
    require(tags.contains(23)==tags.contains(2),"so_plt_tags_incomplete");
    if (tags.contains(23)) { require(tags[20]==17,"so_plt_requires_rel");relocate(tags[23],tags[2],true); }
    if (tags.contains(0x6ffffffa)) {
        const auto rel_size=tags.contains(DT_RELSZ)?tags[DT_RELSZ]:0;
        require(tags[0x6ffffffa]<=rel_size/8,"so_relcount_invalid");
        for (std::uint32_t i=0;i<tags[0x6ffffffa];++i) require(relocations[i].type==R_ARM_RELATIVE,"so_relcount_not_relative");
    }
    require(tags.contains(kDtAndroidRel)==tags.contains(kDtAndroidRelsz),"so_aps2_tags_incomplete");
    if (tags.contains(kDtAndroidRel)) {
        const auto size=tags[kDtAndroidRelsz];
        require(size<=128*1024 && (!tags.contains(DT_RELENT) || tags[DT_RELENT]==8),"so_aps2_size");
        const auto packed=decodeAndroidRel32(f.subspan(fileOffset(tags[kDtAndroidRel],size),size),
                                             kMaxRelocations-relocations.size());
        for (const auto& entry:packed) addRelocation(entry.offset,entry.info,false);
        image.packed_relocations+=static_cast<std::uint32_t>(packed.size());
    }
    const bool standard_relr=tags.contains(kDtRelr)||tags.contains(kDtRelrsz)||tags.contains(kDtRelrent);
    const bool android_relr=tags.contains(kDtAndroidRelr)||tags.contains(kDtAndroidRelrsz)||tags.contains(kDtAndroidRelrent);
    require(!(standard_relr && android_relr),"so_relr_duplicate_tables");
    if (standard_relr || android_relr) {
        const auto address=android_relr?kDtAndroidRelr:kDtRelr;
        const auto size=android_relr?kDtAndroidRelrsz:kDtRelrsz;
        const auto entry=android_relr?kDtAndroidRelrent:kDtRelrent;
        require(tags.contains(address) && tags.contains(size) && tags.contains(entry) && tags[entry]==4 &&
            tags[size]<=kMaxRelocations*4,"so_relr_tags_invalid");
        const auto relative=decodeRelr32(f.subspan(fileOffset(tags[address],tags[size]),tags[size]),
                                         kMaxRelocations-relocations.size());
        for (const auto offset:relative) addRelocation(offset,R_ARM_RELATIVE,false);
        image.relr_relocations+=static_cast<std::uint32_t>(relative.size());
    }
    for (const auto& s:relro) {
        require(std::any_of(loads.begin(),loads.end(),[&](const Segment& load){
            // LLD can round PT_GNU_RELRO beyond the file-backed end of a PT_LOAD,
            // but it must remain inside the pages of the writable segment.
            const auto page_end=(std::uint64_t{load.address}+load.memsz+kGuestPageSize-1)&~std::uint64_t{kGuestPageSize-1};
            return (load.flags&Write) && s.address>=load.address && std::uint64_t{s.address}+s.memsz<=page_end;
        }),"so_relro_unmapped");
    }
    object.relro=std::move(relro);
    return object;
}

const Symbol* resolveSymbol(const Object& object,std::uint32_t index,std::span<const Object> group) {
    const auto& symbol=object.symbols[index];
    if (symbol.section && (group.empty() || symbol.bind()==STB_LOCAL || symbol.visibility()!=STV_DEFAULT))
        return &symbol;
    for (const auto& candidate:group) {
        const auto it=candidate.exports.find(symbol.name);
        if (it==candidate.exports.end()) continue;
        const auto& result=candidate.symbols[it->second];
        require(symbol.type()==STT_NOTYPE || symbol.type()==result.type(),"so_import_type_mismatch");
        return &result;
    }
    if (symbol.bind()==STB_WEAK && !symbol.name.empty()) return nullptr;
    throw std::invalid_argument("so_dependency_symbol_missing");
}

void applyRelocations(LoadedSharedObject& image,const Object& object,std::span<const Object> group) {
    for (const auto& reloc:object.relocations) {
        auto value=object.bias+reloc.addend;
        if (reloc.type!=R_ARM_RELATIVE) {
            const auto* definition=resolveSymbol(object,reloc.symbol,group);
            value=definition?definition->address:0;
            if (reloc.type==R_ARM_ABS32) {
                const auto thumb=definition && definition->type()==STT_FUNC ? value&1u : 0;
                value=((value&~thumb)+reloc.addend)|thumb;
            }
        }
        const std::array<std::uint8_t,4> bytes{static_cast<std::uint8_t>(value),static_cast<std::uint8_t>(value>>8),
            static_cast<std::uint8_t>(value>>16),static_cast<std::uint8_t>(value>>24)};
        require(image.memory.write(reloc.address,bytes),"so_relocation_write_failed");
        if (std::find(image.relocation_types.begin(),image.relocation_types.end(),reloc.type)==image.relocation_types.end())
            image.relocation_types.push_back(reloc.type);
    }
    image.relocations+=static_cast<std::uint32_t>(object.relocations.size());
    for (const auto& segment:object.relro) {
        const auto start=(object.bias+segment.address)&~(kGuestPageSize-1);
        const auto end=(std::uint64_t{object.bias}+segment.address+segment.memsz+kGuestPageSize-1)&~std::uint64_t{kGuestPageSize-1};
        require(end-start<=8*1024*1024,"so_relro_limit");
        image.memory.makeReadOnly(start,static_cast<std::uint32_t>(end-start));
        image.relro_pages+=static_cast<std::uint32_t>((end-start)/kGuestPageSize);
    }
}

void finishImage(LoadedSharedObject& image,const Object& root) {
    for (const auto& [name,index]:root.exports) {
        const auto& symbol=root.symbols[index];
        image.exports.emplace(name,GuestSymbol{symbol.address,symbol.size,symbol.type()});
    }
    image.load_bias=root.bias;
    image.memory.map(0x70000000,65536,Read|Write);
    image.stack_pointer=0x7000fff0;
}

void addHooks(const HookTable& hooks,bool reverse,GuestMemory& memory,std::vector<std::uint32_t>& output) {
    const auto append=[&](std::uint32_t address) {
        if (!address || address==UINT32_MAX) return;
        const auto width=address&1u?2u:4u;
        require((address&~1u)%width==0 && memory.access(address&~1u,width,Read|Execute),"so_hook_function_invalid");
        require(output.size()<128,"so_hook_limit");
        output.push_back(address);
    };
    if (!reverse) append(hooks.function);
    for (std::uint32_t i=0;i<hooks.count;++i) {
        const auto index=reverse?hooks.count-1-i:i;
        std::array<std::uint8_t,4> wire{};
        require(memory.read(hooks.array+index*4,wire),"so_hook_array_unmapped");
        append(u32(wire,0));
    }
    if (reverse) append(hooks.function);
}
}

LoadedSharedObject loadSharedObject32(std::span<const std::uint8_t> file,std::uint32_t bias) {
    LoadedSharedObject image{};
    const auto object=parseObject(file,bias,false,image);
    applyRelocations(image,object,{});
    finishImage(image,object);
    return image;
}

LoadedSharedObject linkSharedObjects32(std::span<const std::uint8_t> root,std::span<const GuestSharedLibrary> libraries,
                                   std::uint32_t bias) {
    require(libraries.size()<=kMaxLibraries,"so_dependency_limit");
    std::map<std::string_view,std::span<const std::uint8_t>,std::less<>> supplied;
    for (const auto& library:libraries) {
        require(validLibraryName(library.soname),"so_dependency_name_invalid");
        require(supplied.emplace(library.soname,library.bytes).second,"so_duplicate_dependency");
    }

    LoadedSharedObject image{};
    std::vector<Object> objects;
    objects.reserve(libraries.size()+1);
    objects.push_back(parseObject(root,bias,true,image));
    std::map<std::string,std::size_t,std::less<>> loaded;
    if (!objects.front().soname.empty()) {
        require(validLibraryName(objects.front().soname),"so_soname_invalid");
        require(!supplied.contains(objects.front().soname),"so_duplicate_dependency");
        loaded.emplace(objects.front().soname,0);
    }
    // Appending here assigns load slots and symbol lookup order breadth first.
    for (std::size_t index=0;index<objects.size();++index) {
        for (const auto& dependency:objects[index].needed) {
            if (loaded.contains(dependency)) continue;
            const auto found=supplied.find(dependency);
            require(found!=supplied.end(),"so_dependency_missing");
            const auto next_bias=std::uint64_t{bias}+objects.size()*kModuleStride;
            require(next_bias<=0x30000000,"so_dependency_address_limit");
            auto object=parseObject(found->second,static_cast<std::uint32_t>(next_bias),true,image);
            require(object.soname.empty() || object.soname==dependency,"so_dependency_soname_mismatch");
            loaded.emplace(dependency,objects.size());
            objects.push_back(std::move(object));
        }
    }
    for (const auto& object:objects) applyRelocations(image,object,objects);
    // A diamond shares one initializer. Mark nodes before visiting their
    // dependencies so an ELF cycle eventually returns to the owning object.
    std::vector<bool> visited(objects.size());
    std::vector<std::size_t> lifecycle_order;
    const auto visit=[&](auto&& self,std::size_t index)->void {
        if (visited[index]) return;
        visited[index]=true;
        for (const auto& dependency:objects[index].needed) self(self,loaded.at(dependency));
        lifecycle_order.push_back(index);
    };
    visit(visit,0);
    for (const auto index:lifecycle_order) addHooks(objects[index].init,false,image.memory,image.initializers);
    for (auto it=lifecycle_order.rbegin();it!=lifecycle_order.rend();++it)
        addHooks(objects[*it].fini,true,image.memory,image.finalizers);
    image.dependency_count=static_cast<std::uint32_t>(objects.size()-1);
    finishImage(image,objects.front());
    return image;
}
}
