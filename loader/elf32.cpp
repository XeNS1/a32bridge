#include "elf32.h"
#include "arm_capabilities.h"
#include <algorithm>
#include <array>
#include <cerrno>
#include <stdexcept>
#include <string>
#include <sys/auxv.h>
#include <sys/random.h>
#include <unistd.h>
#include <vector>

namespace a32bridge {
namespace {
std::uint16_t u16(std::span<const std::uint8_t> f, std::size_t at) {
    return f[at] | (std::uint16_t{f[at+1]} << 8);
}
std::uint32_t u32(std::span<const std::uint8_t> f, std::size_t at) {
    return u16(f, at) | (std::uint32_t{u16(f, at+2)} << 16);
}
void require(bool ok, const char* message) { if (!ok) throw std::invalid_argument(message); }
struct Segment { std::uint32_t offset, address, filesz, memsz, flags; };
struct Executable {
    std::uint32_t entry=0,headers=0,initial_break=0,bias=0;
    std::uint16_t header_count=0;
    std::string interpreter;
};
enum class LoadRole { Static, Program, Interpreter };
constexpr std::uint32_t kStackBase=0x70000000,kStackStringLimit=8192;

void buildInitialStack(LoadedElf& image,const ElfStartup& startup,const Executable& executable_image) {
    require(!startup.executable.empty() && startup.arguments.size()<=64 && startup.environment.size()<=64,
            "elf_startup_argument_limit");
    image.memory.map(kStackBase,guestStackSize(image.memory),Read|Write);
    image.memory.labelRange(kStackBase,guestStackSize(image.memory),std::make_shared<const GuestMemory::MappingLabel>(
        GuestMemory::MappingLabel{"[stack]"}));
    std::uint32_t cursor=kStackBase+guestStackSize(image.memory);
    std::uint32_t string_bytes=0;
    auto pushString=[&](std::string_view text) {
        require(text.size()<kStackStringLimit-string_bytes && text.find('\0')==std::string_view::npos,
                "elf_startup_string_limit");
        const auto size=static_cast<std::uint32_t>(text.size()+1);
        cursor-=size;
        string_bytes+=size;
        const auto* bytes=reinterpret_cast<const std::uint8_t*>(text.data());
        if (!text.empty()) image.memory.initialize(cursor,{bytes,text.size()});
        return cursor; // The zero-initialized page supplies the terminator.
    };
    const auto executable=pushString(startup.executable),platform=pushString("v7l");
    image.executable_path=startup.executable;
    const auto appendArgument=[&](std::string_view argument) {
        image.command_line.insert(image.command_line.end(),argument.begin(),argument.end());
        image.command_line.push_back(0);
    };
    appendArgument(startup.executable);
    std::vector<std::uint32_t> words{static_cast<std::uint32_t>(startup.arguments.size()+1),executable};
    for (const auto& argument:startup.arguments) {
        words.push_back(pushString(argument));
        appendArgument(argument);
    }
    words.push_back(0);
    for (const auto& variable:startup.environment) words.push_back(pushString(variable));
    words.push_back(0);

    std::array<std::uint8_t,16> random{};
    std::size_t filled=0;
    while (filled<random.size()) {
        const auto count=::getrandom(random.data()+filled,random.size()-filled,0);
        if (count<0 && errno==EINTR) continue;
        if (count<=0) throw std::runtime_error("elf_startup_random_failed");
        filled+=static_cast<std::size_t>(count);
    }
    cursor=(cursor-static_cast<std::uint32_t>(random.size()))&~15u;
    image.memory.initialize(cursor,random);
    const auto random_address=cursor;
    const auto aux=[&](std::uint32_t tag,std::uint32_t value) {
        words.push_back(tag);words.push_back(value);
    };
    if (executable_image.headers) {
        aux(AT_PHDR,executable_image.headers);
        aux(AT_PHENT,32);
        aux(AT_PHNUM,executable_image.header_count);
    }
    aux(AT_ENTRY,image.program_entry);
    aux(AT_BASE,image.interpreter_bias);
    aux(AT_FLAGS,0);
    aux(AT_PAGESZ,kGuestPageSize);
    const auto ticks=::sysconf(_SC_CLK_TCK);
    require(ticks>0 && static_cast<unsigned long>(ticks)<=UINT32_MAX,"invalid_clock_frequency");
    aux(AT_CLKTCK,static_cast<std::uint32_t>(ticks));
    aux(AT_UID,::getuid());
    aux(AT_EUID,::geteuid());
    aux(AT_GID,::getgid());
    aux(AT_EGID,::getegid());
    aux(AT_SECURE,::getauxval(AT_SECURE)!=0);
    aux(AT_HWCAP,armv7::hwcap);
    aux(AT_HWCAP2,0);
    aux(AT_PLATFORM,platform);
    aux(AT_RANDOM,random_address);
    aux(AT_EXECFN,executable);
    aux(AT_NULL,0);

    std::vector<std::uint8_t> bytes;
    bytes.reserve(words.size()*4);
    for (const auto word:words)
        for (unsigned offset=0;offset<4;++offset)
            bytes.push_back(static_cast<std::uint8_t>(word>>(offset*8)));
    image.stack_pointer=(cursor-static_cast<std::uint32_t>(bytes.size()))&~15u;
    image.memory.initialize(image.stack_pointer,bytes);
}
Executable mapExecutable(std::span<const std::uint8_t> file,LoadRole role,LoadedElf& image,std::string_view path) {
    require(file.size() >= 52 && file.size() <= 4 * 1024 * 1024, "elf_file_size");
    require(file[0]==0x7f && file[1]=='E' && file[2]=='L' && file[3]=='F', "elf_magic");
    require(file[4]==1 && file[5]==1 && file[6]==1 && (file[7]==0 || file[7]==3), "elf_encoding");
    const auto type=u16(file,16);
    if (role==LoadRole::Static) require(type==2,"elf_requires_static_exec");
    else require(type==3 || (role==LoadRole::Program && type==2),"elf_interpreted_type");
    Executable executable;
    executable.bias=type==2?0:(role==LoadRole::Program?0x10000000u:0x20000000u);
    require(u16(file,18)==40 && u32(file,20)==1, "elf_machine_version");
    const auto flags = u32(file,36);
    require((flags & 0xff000000u)==0x05000000u && (flags & 0x00ffffffu & ~0x200u)==0, "elf_requires_eabi5_softfp");
    require(u16(file,40)==52 && u16(file,42)==32, "elf_header_sizes");
    const auto phoff = u32(file,28);
    const auto count = u16(file,44);
    require(count && count<=32 && phoff>=52 && std::uint64_t{phoff}+std::uint64_t{count}*32<=file.size(), "elf_phdr_bounds");
    std::vector<Segment> segments;
    bool dynamic=false;
    for (std::uint32_t i=0; i<count; ++i) {
        const auto at=phoff+i*32;
        const auto type=u32(file,at);
        if (role==LoadRole::Static) require(type!=2 && type!=3 && type!=7, "elf_dynamic_or_tls_unsupported");
        if (type==2) {
            require(!dynamic,"elf_duplicate_dynamic");
            dynamic=true;
        }
        if (type==3) {
            require(role==LoadRole::Program && executable.interpreter.empty(),"elf_interpreter_forbidden");
            const auto offset=u32(file,at+4),length=u32(file,at+16);
            require(length>=2 && length<=256 && std::uint64_t{offset}+length<=file.size(),"elf_interpreter_bounds");
            const auto* text=reinterpret_cast<const char*>(file.data()+offset);
            require(text[0]=='/' && text[length-1]=='\0' &&
                std::string_view{text,length-1}.find('\0')==std::string_view::npos,"elf_interpreter_path");
            executable.interpreter.assign(text,length-1);
        }
        if (type==0x6474e551) require((u32(file,at+24)&Execute)==0, "elf_executable_stack");
        if (type!=1) continue;
        Segment s{u32(file,at+4),u32(file,at+8),u32(file,at+16),u32(file,at+20),u32(file,at+24)};
        const auto alignment=u32(file,at+28);
        require(s.filesz<=s.memsz && std::uint64_t{s.offset}+s.filesz<=file.size(), "elf_segment_file_bounds");
        require(std::uint64_t{executable.bias}+s.address+s.memsz<=(std::uint64_t{1}<<32) &&
            std::uint64_t{executable.bias}+s.address>=kGuestPageSize,"elf_segment_address_bounds");
        require((alignment<=1 || (alignment & (alignment-1))==0)
            && (alignment<=1 || (s.address%alignment==s.offset%alignment && executable.bias%alignment==0))
            && s.address%kGuestPageSize==s.offset%kGuestPageSize, "elf_segment_alignment");
        require(s.flags<=7 && (s.flags&Read) && (s.flags&(Write|Execute))!=(Write|Execute), "elf_segment_permissions");
        if (s.memsz) segments.push_back(s);
    }
    require(!segments.empty(), "elf_no_load_segments");
    if (role!=LoadRole::Static) require(dynamic,"elf_dynamic_missing");
    std::uint64_t previousEnd=0,mapped=0;
    const auto phend=std::uint64_t{phoff}+std::uint64_t{count}*32;
    const auto backing=std::make_shared<const GuestMemory::MappingLabel>(
        GuestMemory::MappingLabel{std::string{path.substr(0,kStackStringLimit)},0,true});
    for (const auto& s:segments) {
        const auto address=executable.bias+s.address;
        const auto base=address & ~(kGuestPageSize-1);
        const auto end=(std::uint64_t{address}+s.memsz+kGuestPageSize-1)&~std::uint64_t{kGuestPageSize-1};
        require(base>=previousEnd && end-base<=8*1024*1024, "elf_segment_overlap_or_limit");
        mapped+=end-base;
        require(mapped<=8*1024*1024,"elf_segment_overlap_or_limit");
        previousEnd=end;
        image.memory.map(base,static_cast<std::uint32_t>(end-base),static_cast<std::uint8_t>(s.flags));
        image.memory.initialize(address,file.subspan(s.offset,s.filesz));
        if (s.filesz) {
            const auto file_end=(std::uint64_t{address}+s.filesz+kGuestPageSize-1)&~std::uint64_t{kGuestPageSize-1};
            image.memory.labelRange(base,static_cast<std::uint32_t>(file_end-base),backing,s.offset-(address-base));
        }
        if (!executable.headers && phoff>=s.offset && phend<=std::uint64_t{s.offset}+s.filesz)
            executable.headers=address+(phoff-s.offset);
        image.bss_bytes+=s.memsz-s.filesz;
    }
    const auto entry64=std::uint64_t{executable.bias}+u32(file,24);
    require(entry64<=UINT32_MAX,"elf_entry_not_executable");
    executable.entry=static_cast<std::uint32_t>(entry64);
    executable.initial_break=previousEnd<(std::uint64_t{1}<<32) ? static_cast<std::uint32_t>(previousEnd) : 0;
    const auto entry=executable.entry&~1u;
    const auto width=(executable.entry&1u)?2u:4u;
    require(entry%width==0, "elf_entry_alignment");
    require(std::any_of(segments.begin(),segments.end(),[&](const Segment& segment) {
        const auto start=std::uint64_t{executable.bias}+segment.address;
        return (segment.flags&Execute) && entry>=start && std::uint64_t{entry}+width<=start+segment.memsz;
    }),"elf_entry_not_executable");
    executable.header_count=count;
    image.load_segments+=static_cast<std::uint32_t>(segments.size());
    return executable;
}
}

LoadedElf loadElf32(std::span<const std::uint8_t> file,const ElfStartup& startup) {
    LoadedElf image{};
    image.memory=GuestMemory(startup.profile);
    const auto executable=mapExecutable(file,LoadRole::Static,image,startup.executable);
    image.entry=image.program_entry=executable.entry;
    image.initial_break=executable.initial_break;
    buildInitialStack(image,startup,executable);
    return image;
}

LoadedElf loadInterpretedElf32(std::span<const std::uint8_t> program,std::string_view interpreter_path,
                              std::span<const std::uint8_t> interpreter,const ElfStartup& startup) {
    LoadedElf image{};
    image.memory=GuestMemory(startup.profile);
    const auto executable=mapExecutable(program,LoadRole::Program,image,startup.executable);
    require(!executable.interpreter.empty() && executable.interpreter==interpreter_path,"elf_interpreter_mismatch");
    require(executable.headers!=0,"elf_program_headers_unmapped");
    const auto loader=mapExecutable(interpreter,LoadRole::Interpreter,image,interpreter_path);
    image.entry=loader.entry;
    image.program_entry=executable.entry;
    image.interpreter_bias=loader.bias;
    image.initial_break=executable.initial_break;
    buildInitialStack(image,startup,executable);
    return image;
}
}
