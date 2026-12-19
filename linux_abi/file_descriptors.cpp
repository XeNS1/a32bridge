#include "arm_eabi.h"
#include "arm_capabilities.h"
#include "arm_wire.h"

#include <algorithm>
#include <bit>
#include <cerrno>
#include <charconv>
#include <dirent.h>
#include <iomanip>
#include <linux/stat.h>
#include <sched.h>
#include <set>
#include <sstream>
#include <stdexcept>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <unistd.h>

namespace a32bridge {
namespace {
constexpr std::uint32_t kCurrentDirectory=static_cast<std::uint32_t>(-100);
constexpr unsigned kNonblocking=04000, kLargeFile=0400000, kCloseOnExec=02000000;
constexpr unsigned kDirectory=040000,kNoFollow=0100000;
constexpr unsigned kCreate=0100,kExclusive=0200,kTruncate=01000;
constexpr unsigned kAtSymlinkNoFollow=0x100,kAtEffectiveAccess=0x200,kAtNoAutomount=0x800,kAtEmptyPath=0x1000;
constexpr std::uint64_t kFdLinkInode=0x3000000;
constexpr std::size_t kVectorLimit=1024, kPathLimit=4096, kNameLimit=255;
constexpr std::uint32_t kDirectoryBuffer=4096;

// Old NDK cpufeatures first opens /proc/cpuinfo even when getauxval is
// available. Expose ARM feature names for the CPU IDs visible to the executor.
// Never pass through the host's CPU model, serial number or architecture.
std::string formatCpuInfo(const cpu_set_t& visible) {
    std::string description="\nmodel name\t: ARMv7 Processor (v7l)\nFeatures\t:";
    for (const auto feature:armv7::capabilities) {
        description+=' ';
        description+=feature.name;
    }
    description+="\nCPU architecture: 7\n\n";
    std::string text;
    for (unsigned cpu=0;cpu<CPU_SETSIZE;++cpu) if (CPU_ISSET(cpu,&visible)) {
        text+="processor\t: ";
        text+=std::to_string(cpu);
        text+=description;
    }
    return text;
}

// Bionic uses this file for sysconf(_SC_NPROCESSORS_ONLN). Match the
// virtual /proc/cpuinfo, including holes in the executor's CPU mask.
constexpr std::string_view onlinePath="/sys/devices/system/cpu/online";
std::string formatOnline(const cpu_set_t& visible) {
    std::string text;
    for (unsigned cpu=0;cpu<CPU_SETSIZE;++cpu) {
        if (!CPU_ISSET(cpu,&visible)) continue;
        if (!text.empty()) text+=',';
        const auto first=cpu;
        while (cpu+1<CPU_SETSIZE && CPU_ISSET(cpu+1,&visible)) ++cpu;
        text+=std::to_string(first);
        if (first!=cpu) text+="-"+std::to_string(cpu);
    }
    return text+'\n';
}

std::string_view parentPath(std::string_view path) {
    return path.substr(0,std::max<std::size_t>(1,path.rfind('/')));
}

void writeLittleEndian(std::span<std::uint8_t> out,std::uint64_t value) {
    for (auto& byte:out) { byte=static_cast<std::uint8_t>(value);value>>=8; }
}

std::uint32_t readWord(std::span<const std::uint8_t,4> bytes) {
    return bytes[0] | (std::uint32_t{bytes[1]}<<8) | (std::uint32_t{bytes[2]}<<16) | (std::uint32_t{bytes[3]}<<24);
}
}

ArmEabi::ArmEabi(GuestMemory& memory,std::uint32_t initial_break,std::uint32_t& thread_pointer,std::span<const GuestFile> files,
                std::string_view executable_path,std::span<const std::uint8_t> command_line,
                MemoryFile::PipeHoles pipe_holes)
    :memory_(memory),initial_break_(initial_break),break_(initial_break),thread_pointer_(thread_pointer),
     process_id_(static_cast<std::uint32_t>(::getpid())),next_tid_(process_id_+1),files_(files),
     executable_path_(executable_path),command_line_(command_line),pipe_holes_(pipe_holes) {
    threads_.reserve(memory.isApplication()?kApplicationThreadLimit:kThreadLimit);
    auto& leader=threads_.emplace_back();
    leader.status=ThreadStatus::Runnable;
    leader.tid=process_id_;
    errno=0;
    executor_nice_=::getpriority(PRIO_PROCESS,0);
    if (executor_nice_==-1 && errno) throw std::runtime_error("executor getpriority");
    leader.nice=executor_nice_;
    const auto policy=::sched_getscheduler(0);
    sched_param param{};
    if (policy<0 || ::sched_getparam(0,&param)) throw std::runtime_error("executor scheduling policy");
    leader.policy=static_cast<std::uint32_t>(policy);
    leader.rt_priority=static_cast<std::uint32_t>(param.sched_priority);
    realtime_threads_=leader.rt_priority!=0;
    const auto basename=executable_path.substr(executable_path.find_last_of('/')+1);
    std::copy_n(basename.begin(),std::min(basename.size(),leader.name.size()-1),leader.name.begin());
    for (const auto& file:files_) {
        const auto path=std::string_view{file.path};
        for (auto slash=path.find('/',1);slash!=std::string_view::npos;slash=path.find('/',slash+1))
            directories_.try_emplace(std::string{path.substr(0,slash)},Directory{0x2000000u+directories_.size()});
        if ((file.storage || !file.inputs.empty()) && !file.scratch_directory)
            throw std::invalid_argument("storage attached to read-only file");
        if (file.scratch_directory) {
            if (file.storage) {
                if (storage_ && storage_!=file.storage) throw std::invalid_argument("multiple guest volumes");
                storage_=file.storage;
            }
            if (path.size()<2 || path.front()!='/' || path.back()=='/' || path.size()>=kPathLimit ||
                path.find("//")!=path.npos || path.find("/../")!=path.npos || path.find("/./")!=path.npos ||
                path.ends_with("/..") || path.ends_with("/.") || file.backing || !file.contents.empty())
                throw std::invalid_argument("invalid guest scratch directory");
            auto& dir=directories_.try_emplace(file.path,Directory{0x2000000u+directories_.size()}).first->second;
            dir.mode=0700;
            dir.scratch=true;
            dir.root=&file;
            if (!file_budget_) file_budget_=std::make_shared<MemoryFile::Budget>();
        }
    }
    if (storage_) restoreVolume();
    // Restore first so imported files never suppress a private save, and
    // existing writable directories keep their mode, inode and owner.
    for (const auto& root:files_) if (!root.inputs.empty()) mountInputs(root);
    for (const auto& entry:directories_) {
        if (entry.first=="/") continue;
        auto parent=directories_.find(parentPath(entry.first));
        if (parent!=directories_.end()) ++parent->second.links;
    }
    descriptors_[0].file=std::make_shared<OpenFile>(OpenFile{FileKind::Input,0,{},0,1,"/dev/stdin"});
    descriptors_[1].file=std::make_shared<OpenFile>(OpenFile{FileKind::Output,kWriteOnly,{},0,1,"/dev/stdout"});
    descriptors_[2].file=std::make_shared<OpenFile>(OpenFile{FileKind::Error,kWriteOnly,{},0,1,"/dev/stderr"});
    cpu_origin_=cpu_slice_=CpuUsage::sample();
}

void ArmEabi::mountInputs(const GuestFile& root) {
    for (const auto& input:root.inputs) {
        const std::string_view relative=input.relative;
        if (!input.backing || root.path.size()+1+relative.size()>=kPathLimit ||
            relative.find('\0')!=relative.npos)
            throw std::invalid_argument("invalid mount input");
        for (std::size_t start=0;;) {
            const auto end=relative.find('/',start);
            const auto part=relative.substr(start,end-start);
            if (part.empty() || part.size()>kNameLimit || part=="." || part=="..")
                throw std::invalid_argument("invalid mount input path");
            if (end==relative.npos) break;
            start=end+1;
        }
        const auto path=root.path+"/"+input.relative;
        // A private file can also hide an entire imported subtree.
        bool hidden=false;
        for (auto i=path.find('/',root.path.size()+1);i!=path.npos;i=path.find('/',i+1)) {
            const auto prefix=path.substr(0,i);
            if (const auto it=directories_.find(prefix);it!=directories_.end()) {
                if (it->second.root==&root) continue;
                hidden=true;
                break;
            }
            if (resolveFile(prefix,false) || restored_directories_+named_files_.size()>=nodeLimit ||
                i>nameLimit-directory_name_bytes_) {
                hidden=true;
                break;
            }
            directories_.emplace(prefix,Directory{0x2000000u+directories_.size(),0700,true,2,&root});
            ++restored_directories_;
            directory_name_bytes_+=i;
        }
        if (!hidden && !resolveFile(path,false))
            mount_inputs_.emplace(path,MountInput{0x1000000u+mount_inputs_.size(),input.backing->bytes()});
    }
}

ArmEabi::Descriptor* ArmEabi::descriptor(std::uint32_t fd) {
    return fd<descriptors_.size() && descriptors_[fd].file ? &descriptors_[fd] : nullptr;
}

std::uint32_t ArmEabi::installDescriptor(std::uint32_t first,std::shared_ptr<OpenFile> file,bool close_on_exec) {
    for (auto fd=first;fd<descriptors_.size();++fd) {
        if (!descriptors_[fd].file) {
            descriptors_[fd]={std::move(file),close_on_exec};
            return fd;
        }
    }
    return error(EMFILE);
}

std::uint32_t ArmEabi::duplicate(std::uint32_t source,std::uint32_t target,bool close_on_exec,bool exact) {
    const auto* old=descriptor(source);
    if (!old || (exact && target>=descriptors_.size())) return error(EBADF);
    if (!exact) return installDescriptor(target,old->file,close_on_exec);
    if (source!=target) {
        if (const auto& previous=descriptors_[target].file;previous) {
            if (previous->named) syncFile(*previous,false);
            if (previous->memory_file && !(previous->flags&kPathOnly)) previous->memory_file->locks_.clear();
        }
        descriptors_[target]={old->file,close_on_exec};
    }
    return target;
}

std::uint32_t ArmEabi::recordLock(OpenFile& file,unsigned command,std::uint32_t argument) {
    if (file.flags&kPathOnly) return error(EBADF);
    if (!file.memory_file) return error(EINVAL);
    // ARM flock is 16 bytes, flock64 aligns both offsets on 8 bytes.
    constexpr unsigned readLock=0,writeLock=1,unlock=2;
    constexpr auto eof=std::uint64_t{1}<<63;
    const unsigned width=command>=12?8:4;
    const bool query=command==5 || command==12 || command==36;
    std::array<std::uint8_t,32> storage{};
    auto data=std::span{storage}.first(4*width);
    if (!memory_.read(argument,data)) return error(EFAULT);
    const auto type=unsigned(arm_wire::unpackWord(data.first(2)));
    const auto whence=arm_wire::unpackWord(data.subspan(2,2));
    if (type>unlock || (query && type==unlock) || whence>2) return error(EINVAL);
    if (!query && ((type==readLock && (file.flags&kAccessMode)==kWriteOnly) ||
                   (type==writeLock && !(file.flags&kAccessMode)))) return error(EBADF);
    const auto offset=[&](unsigned i)->std::int64_t {
        const auto v=arm_wire::unpackWord(data.subspan(i*width,width));
        return width==8?std::bit_cast<std::int64_t>(v):std::bit_cast<std::int32_t>(std::uint32_t(v));
    };
    const auto origin=whence==1?file.offset:whence==2?file.length():0;
    const auto start=offset(1),length=offset(2);
    if (origin>=eof || (start>0 && std::uint64_t(start)>=eof-origin)) return error(EOVERFLOW);
    const auto pos=origin+start;
    if (pos>=eof || (length<0 && pos+length>=eof)) return error(EINVAL);
    if (length>0 && std::uint64_t(length)>eof-pos) return error(EOVERFLOW);
    const auto begin=length<0?pos+length:pos,end=length<0?pos:length?pos+length:eof;
    auto& locks=file.memory_file->locks_;
    if (query) {
        // F_GETLK ignores the calling process's locks. F_OFD_GETLK
        // uses a distinct owner, so it sees overlapping POSIX locks.
        writeLittleEndian(data.first(2),unlock);
        if (command==36) {
            if (arm_wire::unpackWord(data.subspan(24,4))) return error(EINVAL);
            for (const auto& l:locks) {
                if (l.end<=begin || l.begin>=end || (l.type==readLock && type==readLock)) continue;
                writeLittleEndian(data.first(4),l.type);
                writeLittleEndian(data.subspan(8,8),l.begin);
                writeLittleEndian(data.subspan(16,8),l.end==eof?0:l.end-l.begin);
                writeLittleEndian(data.subspan(24,4),process_id_);
                break;
            }
        }
        return memory_.write(argument,data)?0:error(EFAULT);
    }
    // A lock owned by this process replaces overlaps, even via another
    // descriptor. There is no second process on this private filesystem.
    std::vector<MemoryFile::Lock> next;
    const auto add=[&](std::uint64_t a,std::uint64_t b,unsigned mode) {
        if (a>=b || mode==unlock) return;
        if (!next.empty() && next.back().end==a && next.back().type==mode) next.back().end=b;
        else next.push_back({a,b,mode});
    };
    for (const auto& l:locks) add(l.begin,std::min(begin,l.end),l.type);
    add(begin,end,type);
    for (const auto& l:locks) add(std::max(end,l.begin),l.end,l.type);
    if (next.size()>4096) return error(ENOLCK);
    locks.swap(next);
    return 0;
}

std::uint32_t ArmEabi::controlDescriptor(std::uint32_t fd,std::uint32_t command,std::uint32_t argument) {
    auto* desc=descriptor(fd);
    if (!desc) return error(EBADF);
    switch (command) {
    case 0:case 1030: // F_DUPFD / F_DUPFD_CLOEXEC
        if (argument>=descriptors_.size()) return error(EINVAL);
        return duplicate(fd,argument,command==1030,false);
    case 1:return desc->close_on_exec?1:0; // F_GETFD
    case 2:desc->close_on_exec=(argument&1)!=0;return 0; // F_SETFD
    case 3:return desc->file->flags; // F_GETFL
    case 4: { // F_SETFL
        if (desc->file->flags&kPathOnly) return error(EBADF);
        const auto mask=kNonblocking|(desc->file->memory_file?kAppend:0);
        desc->file->flags=(desc->file->flags&~mask)|(argument&mask);
        return 0;
    }
    case 5:case 6:case 7:case 12:case 13:case 14:case 36:
        return recordLock(*desc->file,command,argument);
    case 1031: // F_SETPIPE_SZ
        return desc->file->pipe?desc->file->pipe->resize(argument):error(EBADF);
    case 1032: // F_GETPIPE_SZ
        return desc->file->pipe?desc->file->pipe->capacity():error(EBADF);
    case 1033: // F_ADD_SEALS
        if (!desc->file->memory_file) return error(EINVAL);
        return error(desc->file->memory_file->addSeals(argument,memory_));
    case 1034: // F_GET_SEALS
        return desc->file->memory_file?desc->file->memory_file->seals():error(EINVAL);
    default:return error(EINVAL);
    }
}

const ArmEabi::Directory& ArmEabi::directoryInfo(std::string_view path) const {
    const auto it=directories_.find(path);
    if (it==directories_.end()) throw std::logic_error("guest directory missing");
    return it->second;
}

int ArmEabi::readPath(std::uint32_t dirfd,std::uint32_t address,std::string& path,bool create_directory) {
    // Read only within the current page: a NUL at the last accessible
    // byte is valid even when the following page is unmapped.
    std::array<std::uint8_t,256> bytes;
    for (;;) {
        if (path.size()==kPathLimit) return ENAMETOOLONG;
        const auto at=std::uint64_t{address}+path.size();
        if (at>UINT32_MAX) return EFAULT;
        const auto width=std::min({bytes.size(),kPathLimit-path.size(),
                                   static_cast<std::size_t>(kGuestPageSize-at%kGuestPageSize)});
        const auto part=std::span{bytes}.first(width);
        if (!memory_.read(static_cast<std::uint32_t>(at),part)) return EFAULT;
        const auto end=std::find(part.begin(),part.end(),0);
        path.append(reinterpret_cast<const char*>(part.data()),end-part.begin());
        if (end!=part.end()) break;
    }
    if (path.empty()) return ENOENT;
    std::string_view cursor=path;
    auto directory=working_directory_;
    if (cursor.front()=='/') directory="/";
    else if (dirfd!=kCurrentDirectory) {
        const auto* desc=descriptor(dirfd);
        if (!desc) return EBADF;
        if (desc->file->kind!=FileKind::Directory) return ENOTDIR;
        directory=desc->file->path;
    }
    std::string full;
    while (!cursor.empty()) {
        const auto slash=cursor.find('/');
        const auto name=cursor.substr(0,slash);
        cursor.remove_prefix(name.size()+(slash!=std::string_view::npos));
        if (name.empty()) continue;
        if (file_budget_ && !(directoryInfo(directory).mode&0100)) return EACCES;
        if (name==".") continue;
        if (name=="..") { directory=parentPath(directory);continue; }
        if (name.size()>kNameLimit) return ENAMETOOLONG;
        full.assign(directory);
        if (directory!="/") full.push_back('/');
        full.append(name);
        if (full.size()>=kPathLimit) return ENAMETOOLONG;
        if (slash==std::string_view::npos || (create_directory && cursor.find_first_not_of('/')==cursor.npos)) {
            path=std::move(full);
            return 0;
        }
        // Resolve each directory before processing "..". A missing entry
        // or a non-directory cannot be erased by a later path component.
        if (const auto dir=directories_.find(full);dir!=directories_.end()) directory=dir->first;
        else {
            const auto item=resolveFile(full);
            if (!item) return ENOENT;
            if (item->kind!=FileKind::Directory) return ENOTDIR;
            directory=item->path;
        }
    }
    path.assign(directory);
    return 0;
}

std::uint32_t ArmEabi::makeDirectory(std::uint32_t dirfd,std::uint32_t address,std::uint32_t mode) {
    std::string path;
    if (const auto failure=readPath(dirfd,address,path,true)) return error(failure);
    if (resolveFile(path,false)) return error(EEXIST);
    const auto parent=directories_.find(parentPath(path));
    if (parent==directories_.end()) return error(ENOENT);
    if (!parent->second.scratch) return error(EROFS);
    if ((parent->second.mode&0300)!=0300) return error(EACCES);
    if (restored_directories_+created_directories+named_files_.size()>=nodeLimit || path.size()>nameLimit-directory_name_bytes_) return error(ENOSPC);
    const auto permissions=mode&01777u&~creation_mask_;
    const auto bytes=path.size();
    const auto added=directories_.emplace(std::move(path),Directory{
        0x2000000u+directories_.size(),permissions,true,2,parent->second.root}).first;
    if (parent->second.root->storage) {
        namespace_dirty_=true;
        if (int e=publishVolume()) {
            directories_.erase(added);
            return error(e);
        }
    }
    directory_name_bytes_+=bytes;
    ++parent->second.links;
    ++created_directories;
    return 0;
}

std::uint32_t ArmEabi::changeDirectory(std::uint32_t value,bool by_fd) {
    OpenFile target{};
    if (by_fd) {
        const auto* desc=descriptor(value);
        if (!desc) return error(EBADF);
        target=*desc->file;
    } else if (const auto e=resolvePathFile(kCurrentDirectory,value,false,target)) return error(e);
    if (target.kind!=FileKind::Directory) return error(ENOTDIR);
    if (!(directoryInfo(target.path).mode&0100)) return error(EACCES);
    working_directory_=target.path;
    return 0;
}

std::uint32_t ArmEabi::getDirectory(std::uint32_t address,std::uint32_t size) {
    const auto length=working_directory_.size()+1;
    if (length>kPathLimit) return error(ENAMETOOLONG);
    if (size<length) return error(ERANGE);
    // A directory name can be a non-NUL-terminated prefix of a guest file.
    const std::string path{working_directory_};
    const auto* bytes=reinterpret_cast<const std::uint8_t*>(path.c_str());
    return memory_.write(address,{bytes,length})?static_cast<std::uint32_t>(length):error(EFAULT);
}

std::optional<ArmEabi::ProcLink> ArmEabi::procLink(std::string_view path) const {
    if (path=="/proc/self/cwd") return ProcLink{working_directory_,13};
    if (path=="/proc/self/exe" && !executable_path_.empty()) return ProcLink{executable_path_,11};
    constexpr std::string_view prefix="/proc/self/fd/";
    if (!path.starts_with(prefix)) return std::nullopt;
    path.remove_prefix(prefix.size());
    if (path.empty() || (path.size()>1 && path.front()=='0')) return std::nullopt;
    std::uint32_t fd=0;
    const auto end=path.data()+path.size();
    const auto parsed=std::from_chars(path.data(),end,fd);
    if (parsed.ec!=std::errc{} || parsed.ptr!=end || fd>=descriptors_.size()) return std::nullopt;
    const auto* file=descriptors_[fd].file.get();
    if (!file) return std::nullopt;
    return ProcLink{file->displayPath(),kFdLinkInode+fd,file};
}

void ArmEabi::extendFiles(std::span<const GuestFile> files) {
    if (files.data()!=files_.data() || files.size()<files_.size())
        throw std::invalid_argument("Guest file table moved or shrank");
    decltype(directories_) additions;
    std::set<std::string_view> names;
    for (auto& old:files_) names.emplace(old.path);
    for (const auto& file:files.subspan(files_.size())) {
        const std::string_view path=file.path;
        if (file.scratch_directory || file.storage || !file.inputs.empty() || path.size()<2 || path.size()>=kPathLimit || path[0]!='/' ||
            path.find('\0')!=path.npos || path.starts_with("/proc/") || path.starts_with("/dev/") ||
            (file.backing && !file.contents.empty()) || directories_.contains(path) ||
            additions.contains(path) || !names.emplace(path).second)
            throw std::invalid_argument("Invalid or duplicate guest resource");
        for (std::size_t i=1;;) {
            const auto slash=path.find('/',i);
            const auto name=path.substr(i,slash-i);
            if (name.empty() || name.size()>kNameLimit || name=="." || name=="..")
                throw std::invalid_argument("Invalid guest resource path");
            if (slash==path.npos) break;
            const auto prefix=path.substr(0,slash);
            const auto dir=directories_.find(prefix);
            if (names.contains(prefix) || (dir!=directories_.end() && dir->second.scratch))
                throw std::invalid_argument("Guest resource path conflict");
            if (dir==directories_.end())
                additions.try_emplace(std::string{prefix},Directory{0x2000000u+directories_.size()+additions.size()});
            i=slash+1;
        }
    }
    // Update the original map in place. Existing directory FDs and CWD
    // refer to its keys. No updates are made until validation succeeds.
    for (const auto& [path,dir]:additions) {
        const auto parent=parentPath(path);
        auto existing=directories_.find(parent);
        if (existing!=directories_.end()) ++existing->second.links;
        else ++additions.find(parent)->second.links;
    }
    directories_.merge(additions);
    files_=files;
}

std::optional<ArmEabi::OpenFile> ArmEabi::resolveFile(std::string_view path,bool follow) const {
    if (const auto link=procLink(path)) {
        if (!follow) {
            // Keep the link's name, not its current destination. For example,
            // an O_PATH descriptor for /proc/self/cwd observes a later chdir.
            OpenFile file{FileKind::Link,0,{},0,link->inode};
            file.snapshot=std::make_shared<const std::string>(path);
            file.path=*file.snapshot;
            return file;
        }
        if (link->file) return *link->file;
        path=link->target;
    }
    if (path=="/proc/self/cmdline") return OpenFile{FileKind::Regular,0,command_line_,0,10,"/proc/self/cmdline"};
    if (path=="/proc/self/maps") return OpenFile{FileKind::ProcText,0,{},0,12,"/proc/self/maps"};
    if (path=="/proc/cpuinfo") return OpenFile{FileKind::ProcText,0,{},0,14,"/proc/cpuinfo"};
    if (path==onlinePath) return OpenFile{FileKind::ProcText,0,{},0,15,onlinePath};
    if (path=="/dev/null") return OpenFile{FileKind::Null,0,{},0,3,"/dev/null"};
    if (path=="/dev/zero") return OpenFile{FileKind::Zero,0,{},0,5,"/dev/zero"};
    if (path=="/dev/urandom") return OpenFile{FileKind::Random,0,{},0,9,"/dev/urandom"};
    for (std::size_t index=0;index<files_.size();++index) {
        if (!files_[index].scratch_directory && files_[index].path==path)
            return OpenFile{FileKind::Regular,0,files_[index].bytes(),0,index+16,files_[index].path};
    }
    if (const auto it=named_files_.find(path);it!=named_files_.end()) {
        const auto& entry=it->second;
        return OpenFile{FileKind::MemFile,0,{},0,entry->inode,entry->data->path(),{},entry->data,entry};
    }
    if (const auto dir=directories_.find(path);dir!=directories_.end())
        return OpenFile{FileKind::Directory,0,{},0,dir->second.inode,dir->first};
    if (const auto it=mount_inputs_.find(path);it!=mount_inputs_.end())
        return OpenFile{FileKind::Regular,0,it->second.bytes,0,it->second.inode,it->first};
    return std::nullopt;
}

int ArmEabi::resolvePathFile(std::uint32_t dirfd,std::uint32_t address,bool allow_empty,OpenFile& file,
                             bool follow) {
    std::string path;
    const auto failure=readPath(dirfd,address,path);
    if (failure==ENOENT && allow_empty && path.empty()) {
        if (dirfd==kCurrentDirectory) {
            file=*resolveFile(working_directory_);
            return 0;
        }
        const auto* desc=descriptor(dirfd);
        if (!desc) return EBADF;
        file=*desc->file;
        return 0;
    }
    if (failure) return failure;
    const auto resolved=resolveFile(path,follow);
    if (!resolved) return ENOENT;
    file=*resolved;
    return 0;
}

std::uint32_t ArmEabi::openFile(std::uint32_t dirfd,std::uint32_t path_address,std::uint32_t flags,unsigned mode) {
    constexpr unsigned accepted=kAccessMode|kNonblocking|kLargeFile|kCloseOnExec|kDirectory|kNoFollow|
                                kPathOnly|kCreate|kExclusive|kTruncate|kAppend;
    if ((flags&kAccessMode)==kAccessMode || (flags&~accepted)) return error(EINVAL);
    if (flags&kPathOnly) flags&=kPathOnly|kDirectory|kNoFollow|kCloseOnExec;
    if ((flags&kCreate) && (flags&kDirectory)) return error(EINVAL);
    std::string path;
    if (const auto failure=readPath(dirfd,path_address,path)) return error(failure);
    const bool exclusive=(flags&(kCreate|kExclusive))==(kCreate|kExclusive);
    auto file=resolveFile(path,!exclusive && !(flags&kNoFollow));
    if (file && exclusive) return error(EEXIST);
    if (!file && !(flags&kCreate)) return error(ENOENT);
    // A full descriptor table must not create a file or truncate an old one.
    if ((flags&(kCreate|kTruncate)) && std::none_of(descriptors_.begin(),descriptors_.end(),
            [](const auto& desc){return !desc.file;})) return error(EMFILE);
    const bool created=!file;
    if (created) {
        if (const auto failure=createNamedFile(path,mode,file.emplace())) return error(failure);
    }
    if (file->kind==FileKind::Link && !(flags&kPathOnly)) return error(ELOOP);
    // Only reopen file kinds with independent open descriptions. A copied
    // pipe endpoint, event counter or epoll instance would split its state.
    if (file->pipe || file->hasRecords() || file->kind==FileKind::Epoll ||
        file->kind==FileKind::Input || file->kind==FileKind::Output || file->kind==FileKind::Error)
        return error(ENXIO);
    file->offset=0;
    if ((flags&kDirectory) && file->kind!=FileKind::Directory) return error(ENOTDIR);
    if (file->kind==FileKind::Directory && (flags&(kAccessMode|kCreate|kTruncate))) return error(EISDIR);
    if (file->named && !created && !(flags&kPathOnly)) {
        if ((flags&kAccessMode)!=kWriteOnly && !(file->named->mode&0400)) return error(EACCES);
        if ((flags&(kAccessMode|kTruncate)) && !(file->named->mode&0200)) return error(EACCES);
    }
    if (file->kind==FileKind::Directory && !(flags&kPathOnly) && !(directoryInfo(file->path).mode&0400))
        return error(EACCES);
    const bool read_only=file->kind==FileKind::Regular || file->kind==FileKind::Random || file->kind==FileKind::ProcText;
    if (read_only && (flags&(kAccessMode|kTruncate))) return error(EACCES);
    if ((flags&kTruncate) && file->memory_file && !created) {
        if (auto err=truncateFile(*file,0)) return error(err);
    }
    if (!(flags&kPathOnly) && file->kind==FileKind::ProcText) {
        if (file->path=="/proc/cpuinfo" || file->path==onlinePath) {
            cpu_set_t visible{};
            if (::sched_getaffinity(0,sizeof(visible),&visible)) return error(errno);
            file->snapshot=std::make_shared<const std::string>(
                file->path==onlinePath?formatOnline(visible):formatCpuInfo(visible));
        } else file->snapshot=std::make_shared<const std::string>(formatMappings());
        file->data={reinterpret_cast<const std::uint8_t*>(file->snapshot->data()),file->snapshot->size()};
    }
    file->flags=flags&~(kCreate|kExclusive|kTruncate|kCloseOnExec);
    return installDescriptor(0,std::make_shared<OpenFile>(*file),(flags&kCloseOnExec)!=0);
}

std::uint32_t ArmEabi::readLink(std::uint32_t dirfd,std::uint32_t address,std::uint32_t output,std::uint32_t size) {
    if (!size || size>INT32_MAX) return error(EINVAL);
    std::string path;
    const auto failure=readPath(dirfd,address,path);
    if (failure==ENOENT && path.empty() && dirfd!=kCurrentDirectory) {
        const auto* desc=descriptor(dirfd);
        if (!desc) return error(EBADF);
        if (desc->file->kind!=FileKind::Link) return error(ENOENT);
        path=desc->file->path;
    } else if (failure) return error(failure);
    const auto link=procLink(path);
    if (!link) return error(resolveFile(path)?EINVAL:ENOENT);
    const auto target=link->target;
    if (target.empty()) return error(ENOENT);
    const auto length=std::min<std::size_t>(size,target.size());
    const auto* bytes=reinterpret_cast<const std::uint8_t*>(target.data());
    return memory_.write(output,{bytes,length})?static_cast<std::uint32_t>(length):error(EFAULT);
}

std::uint32_t ArmEabi::transfer(OpenFile& file,std::uint32_t address,std::uint32_t size,bool write,
                                std::uint64_t* position) {
    const auto access=file.flags&kAccessMode;
    if ((file.flags&kPathOnly) || (write ? access==0 : access==kWriteOnly)) return error(EBADF);
    if (file.kind==FileKind::Directory) return error(EISDIR);
    if (file.kind==FileKind::Epoll) return error(EINVAL);
    if (std::uint64_t{address}+size>(std::uint64_t{1}<<32)) return error(EFAULT);
    size=std::min(size,kTransferLimit);
    if (!size) return 0;
    if (file.memory_file) {
        auto& offset=position?*position:file.offset;
        auto cursor=write && (file.flags&kAppend)?file.length():offset;
        const auto result=file.memory_file->transfer(memory_,address,size,cursor,write);
        if (result>0) offset=cursor;
        return static_cast<std::uint32_t>(result);
    }

    if (write) {
        if (file.kind==FileKind::Output || file.kind==FileKind::Error) {
            auto& output=file.kind==FileKind::Output?stdout_text:stderr_text;
            const auto start=output.size();
            if (size>kOutputLimit-start) return error(EFBIG);
            output.resize(start+size);
            if (!memory_.read(address,{reinterpret_cast<std::uint8_t*>(output.data()+start),size})) {
                output.resize(start);
                return error(EFAULT);
            }
        }
        // The only other writable devices are /dev/null and /dev/zero.
        return size;
    }

    if (file.kind==FileKind::Input || file.kind==FileKind::Null) return 0;
    const bool device=file.kind==FileKind::Zero || file.kind==FileKind::Random;
    auto& offset=position?*position:file.offset;
    if (!device) {
        if (offset>=file.data.size()) return 0;
        size=static_cast<std::uint32_t>(std::min<std::uint64_t>(size,file.data.size()-offset));
    }
    static constexpr std::array<std::uint8_t,kGuestPageSize> zeros{};
    std::array<std::uint8_t,kGuestPageSize> random;
    std::uint32_t done=0;
    while (done<size) {
        const auto at=address+done;
        const auto chunk=std::min(size-done,kGuestPageSize-at%kGuestPageSize);
        auto data=std::span<const std::uint8_t>{zeros}.first(chunk);
        if (!device) data=file.data.subspan(offset,chunk);
        if (file.kind==FileKind::Random) {
            if (!memory_.access(at,chunk,Write)) return done?done:error(EFAULT);
            const auto count=::getrandom(random.data(),chunk,(file.flags&kNonblocking)?GRND_NONBLOCK:0);
            if (count<0) return done?done:error(errno);
            data=std::span{random}.first(count);
        }
        // A later fault returns the prefix already copied. Each individual
        // guest write stays atomic, including at the 32-bit address boundary.
        if (!memory_.write(at,data)) return done?done:error(EFAULT);
        done+=data.size();
        if (!device) offset+=data.size();
        if (data.size()!=chunk) break;
    }
    return done;
}

int ArmEabi::importVectors(PendingTransfer& pending) {
    // ARM EABI uses two little-endian 32-bit words per iovec. Take a single
    // snapshot before any transfer or wait, even if the table aliases a buffer.
    static_assert(sizeof(IoVector)==8 && std::endian::native==std::endian::little);
    if (pending.size>kVectorLimit) return EINVAL;
    pending.vectors.resize(pending.size);
    auto* bytes=reinterpret_cast<std::uint8_t*>(pending.vectors.data());
    if (!memory_.read(pending.address,{bytes,pending.vectors.size()*sizeof(IoVector)})) return EFAULT;
    std::uint32_t total=0;
    for (auto& vector:pending.vectors) {
        if (vector.size>INT32_MAX) return EINVAL;
        if (std::uint64_t{vector.address}+vector.size>(std::uint64_t{1}<<32)) return EFAULT;
        vector.size=std::min(vector.size,kTransferLimit-total);
        total+=vector.size;
    }
    pending.size=total;
    return 0;
}

std::uint32_t ArmEabi::transferVector(PendingTransfer& pending,bool write,std::uint64_t* position) {
    auto& file=*pending.file;
    const auto vectors=std::span<const IoVector>{pending.vectors};
    const auto total=pending.size;
    if (!total) return 0;
    // A grow seal applies to the whole operation before any iovec is copied.
    if (write && file.memory_file) {
        const auto start=(file.flags&kAppend)?file.length():(position?*position:file.offset);
        if (const int failure=file.memory_file->checkWrite(start,total)) return error(failure);
    }
    std::uint32_t transferred=0;
    for (const auto& vector:vectors) {
        if (!vector.size) continue;
        const auto result=transfer(file,vector.address,vector.size,write,position);
        if (result>kTransferLimit) return transferred?transferred:result;
        transferred+=result;
        if (result<vector.size) break;
    }
    return transferred;
}

std::uint32_t ArmEabi::readDirectory(OpenFile& file,std::uint32_t address,std::uint32_t size,bool wide) {
    if (file.flags&kPathOnly) return error(EBADF);
    if (file.kind!=FileKind::Directory) return error(ENOTDIR);

    struct Entry { std::uint64_t inode; std::uint8_t type; };
    std::map<std::string,Entry,std::less<>> children{
        {".",{file.inode,DT_DIR}},{"..",{directoryInfo(parentPath(file.path)).inode,DT_DIR}}};
    const auto prefix=file.path=="/"?std::string{"/"}:std::string{file.path}+"/";
    const auto add=[&](std::string_view path,std::uint64_t inode,std::uint8_t type) {
        if (!path.starts_with(prefix)) return;
        const auto name=path.substr(prefix.size());
        if (name.empty() || name.size()>255 || name.find('/')!=std::string_view::npos) return;
        children.try_emplace(std::string{name},Entry{inode,type});
    };
    for (const auto& [directory,info]:directories_) add(directory,info.inode,DT_DIR);
    add("/dev/null",3,DT_CHR);
    add("/dev/zero",5,DT_CHR);
    add("/dev/urandom",9,DT_CHR);
    add("/proc/self/cmdline",10,DT_REG);
    if (!executable_path_.empty()) add("/proc/self/exe",11,DT_LNK);
    add("/proc/self/maps",12,DT_REG);
    add("/proc/self/cwd",13,DT_LNK);
    add("/proc/cpuinfo",14,DT_REG);
    add(onlinePath,15,DT_REG);
    for (std::size_t i=0;i<files_.size();++i)
        if (!files_[i].scratch_directory) add(files_[i].path,i+16,DT_REG);
    for (const auto& [name,entry]:named_files_) add(name,entry->inode,DT_REG);
    for (const auto& [name,entry]:mount_inputs_) add(name,entry.inode,DT_REG);
    if (file.path=="/proc/self/fd") {
        for (std::size_t i=0;i<descriptors_.size();++i) {
            if (descriptors_[i].file) children.try_emplace(std::to_string(i),Entry{kFdLinkInode+i,DT_LNK});
        }
    }
    if (file.offset>=children.size()) return 0;

    const std::size_t word=wide?8:4,name_offset=wide?19:10;
    const auto capacity=std::min(size,kDirectoryBuffer);
    std::array<std::uint8_t,kDirectoryBuffer> bytes{};
    std::size_t used=0;
    auto index=file.offset;
    auto child=children.begin();
    std::advance(child,static_cast<std::ptrdiff_t>(index));
    for (;child!=children.end();++child,++index) {
        const auto& [name,entry]=*child;
        const auto raw_length=name_offset+name.size()+1+(wide?0:1);
        const auto length=(raw_length+word-1)&~(word-1);
        if (length>capacity-used) break;
        auto record=std::span{bytes}.subspan(used,length);
        writeLittleEndian(record.first(word),entry.inode);
        writeLittleEndian(record.subspan(word,word),index+1);
        writeLittleEndian(record.subspan(2*word,2),length);
        record[wide?18:length-1]=entry.type;
        std::copy(name.begin(),name.end(),record.begin()+name_offset);
        used+=length;
    }
    if (!used) return error(EINVAL);
    if (!memory_.write(address,std::span{bytes}.first(used))) return error(EFAULT);
    file.offset=index;
    return static_cast<std::uint32_t>(used);
}

std::string ArmEabi::formatMappings() const {
    std::ostringstream out;
    out << std::setfill('0');
    for (const auto& region:memory_.mappingRanges()) {
        out << std::hex << std::setw(8) << region.begin << '-' << std::setw(8) << region.end << ' '
            << ((region.permissions&Read)?'r':'-')
            << ((region.permissions&Write)?'w':'-')
            << ((region.permissions&Execute)?'x':'-') << (region.label && region.label->shared?"s ":"p ")
            << std::setw(8) << region.offset << " 00:00 " << std::dec << (region.label?region.label->inode:0);
        if (region.label && !region.label->name.empty()) {
            out << ' ';
            for (const auto c:region.label->name) {
                if (c=='\n') out << "\\012";
                else out << c;
            }
        }
        out << '\n';
    }
    return out.str();
}

int ArmEabi::seekFile(OpenFile& file,std::int64_t offset,std::uint32_t whence) {
    if (file.flags&kPathOnly) return EBADF;
    if (file.memory_file && (whence==3 || whence==4))
        return file.memory_file->seekRegion(static_cast<std::uint64_t>(offset),whence==3,file.offset);
    if (whence>2) return EINVAL;
    if (file.kind==FileKind::Input || file.kind==FileKind::Output || file.kind==FileKind::Error || file.pipe) return ESPIPE;
    if (file.hasRecords() || file.kind==FileKind::Epoll) return 0;
    if (file.kind==FileKind::Null || file.kind==FileKind::Zero || file.kind==FileKind::Random) { file.offset=0;return 0; }
    const auto base=whence==0 ? std::uint64_t{0} : (whence==1 ? file.offset : file.length());
    if (offset<0) {
        const auto magnitude=std::uint64_t{0}-static_cast<std::uint64_t>(offset);
        if (magnitude>base) return EINVAL;
        file.offset=base-magnitude;
    } else {
        const auto increase=static_cast<std::uint64_t>(offset);
        if (increase>static_cast<std::uint64_t>(INT64_MAX)-base) return EOVERFLOW;
        file.offset=base+increase;
    }
    return 0;
}

std::uint32_t ArmEabi::getFileStat(const OpenFile& file,std::uint32_t address,StatLayout layout) {
    const auto size=file.kind==FileKind::ProcText?0:file.length();
    const auto blocks=file.memory_file?file.memory_file->blocks():(size+511)/512;
    const auto* dir=file.kind==FileKind::Directory?&directoryInfo(file.path):nullptr;
    const auto links=dir?dir->links:file.named?unsigned(file.named->linked):file.memory_file?0u:1u;
    const bool owned=file.memory_file || (dir && dir->scratch);
    const auto uid=owned?::geteuid():0u;
    const auto gid=owned?::getegid():0u;
    const bool device=file.kind==FileKind::Null || file.kind==FileKind::Zero || file.kind==FileKind::Random;
    const auto rdev=device?0x100|file.inode:0;
    const auto modified=file.named?file.memory_file->modifiedNanos():0;
    unsigned mode;
    switch (file.kind) {
    case FileKind::Directory:mode=0040000|dir->mode;break;
    case FileKind::Link:mode=0120777;break;
    case FileKind::MemFile:mode=0100000|(file.named?file.named->mode:0777);break;
    case FileKind::Regular:case FileKind::ProcText:mode=0100444;break;
    case FileKind::PipeRead:case FileKind::PipeWrite:mode=0010600;break;
    case FileKind::Datagram:mode=0140777;break;
    default:mode=0020666;break;
    }
    std::array<std::uint8_t,256> stat{};
    auto field=[&](std::size_t offset,std::size_t width,std::uint64_t value) {
        writeLittleEndian(std::span{stat}.subspan(offset,width),value);
    };
    std::size_t length;
    if (layout==StatLayout::Legacy) {
        // Linux compat stat has a signed 32-bit file size, 16-bit IDs
        // and the overflow UID/GID for IDs that do not fit in a short.
        if (size>INT32_MAX || file.inode>UINT32_MAX || blocks>UINT32_MAX) return error(EOVERFLOW);
        length=64;
        field(4,4,file.inode);
        field(8,2,mode);
        field(10,2,links);
        field(12,2,uid>UINT16_MAX?65534:uid);
        field(14,2,gid>UINT16_MAX?65534:gid);
        field(16,4,rdev);
        field(20,4,size);
        field(24,4,kGuestPageSize);
        field(28,4,blocks);
        field(40,4,modified/1000000000u);
        field(44,4,modified%1000000000u);
    } else if (layout==StatLayout::Wide) {
        // ARM EABI stat64 includes both the legacy and final inode fields.
        length=104;
        field(12,4,file.inode);
        field(16,4,mode);
        field(20,4,links);
        field(24,4,uid);
        field(28,4,gid);
        field(32,8,rdev);
        field(48,8,size);
        field(56,4,kGuestPageSize);
        field(64,8,blocks);
        field(80,4,modified/1000000000u);
        field(84,4,modified%1000000000u);
        field(96,8,file.inode);
    } else {
        // Expose only fields tracked in the guest filesystem. In particular
        // we don't claim timestamps for immutable images or anonymous files.
        length=256;
        field(0,4,STATX_TYPE|STATX_MODE|STATX_NLINK|STATX_UID|STATX_GID|STATX_INO|STATX_SIZE|STATX_BLOCKS|
                  (file.named?STATX_MTIME:0));
        field(112,8,modified/1000000000u);
        field(120,4,modified%1000000000u);
        field(4,4,kGuestPageSize);
        field(16,4,links);
        field(20,4,uid);
        field(24,4,gid);
        field(28,2,mode);
        field(32,8,file.inode);
        field(40,8,size);
        field(48,8,blocks);
        field(128,4,rdev>>8);
        field(132,4,rdev&255);
    }
    return memory_.write(address,std::span{stat}.first(length))?0:error(EFAULT);
}

std::uint32_t ArmEabi::getFileSystemStat(std::uint32_t address,bool wide,bool memory_file) {
    // ARM EABI statfs is 64 bytes; statfs64 keeps five 64-bit counters.
    std::array<std::uint8_t,88> stat{};
    const auto field=[&](std::size_t offset,std::size_t width,std::uint64_t value) {
        writeLittleEndian(std::span{stat}.subspan(offset,width),value);
    };
    std::uint64_t blocks=0;
    if (memory_file) {
        blocks=MemoryFile::Budget::limit;
        field(wide?16:12,wide?8:4,file_budget_->available);
        field(wide?24:16,wide?8:4,file_budget_->available);
    } else {
        for (const auto& file:files_) blocks+=(file.bytes().size()+kGuestPageSize-1)/kGuestPageSize;
        const auto count=std::count_if(files_.begin(),files_.end(),[](const GuestFile& f){return !f.scratch_directory;});
        field(wide?32:20,wide?8:4,count+directories_.size()+4);
    }
    field(0,4,memory_file?0x01021994u:0xe0f5e1e2u); // TMPFS_MAGIC / EROFS_SUPER_MAGIC
    field(4,4,kGuestPageSize);
    field(8,wide?8:4,blocks);
    field(wide?56:36,4,255);
    field(wide?60:40,4,kGuestPageSize);
    field(wide?64:44,4,memory_file?2:3); // ST_NOSUID, plus ST_RDONLY for the image
    return memory_.write(address,std::span{stat}.first(wide?88:64))?0:error(EFAULT);
}

std::optional<std::uint32_t> ArmEabi::fileSyscall(const std::array<std::uint32_t,16>& r) {
    const auto number=r[7];
    switch (number) {
    case 5:return openFile(kCurrentDirectory,r[0],r[1],r[2]);
    case 8:return openFile(kCurrentDirectory,r[0],kCreate|kTruncate|kWriteOnly,r[1]);
    case 10:return unlinkFile(kCurrentDirectory,r[0],0);
    case 328:return unlinkFile(r[0],r[1],r[2]);
    case 38:return renameFile(kCurrentDirectory,r[0],kCurrentDirectory,r[1],0);
    case 329:case 382:return renameFile(r[0],r[1],r[2],r[3],number==382?r[4]:0);
    case 118:case 148: {
        const auto* desc=descriptor(r[0]);
        if (!desc || (desc->file->flags&kPathOnly)) return error(EBADF);
        if (!desc->file->memory_file && desc->file->kind!=FileKind::Directory &&
            desc->file->kind!=FileKind::Regular) return error(EINVAL);
        return error(syncFile(*desc->file,true));
    }
    case 12:case 133:return changeDirectory(r[0],number==133);
    case 183:return getDirectory(r[0],r[1]);
    case 39:return makeDirectory(kCurrentDirectory,r[0],r[1]);
    case 323:return makeDirectory(r[0],r[1],r[2]);
    case 322:return openFile(r[0],r[1],r[2],r[3]);
    case 85:return readLink(kCurrentDirectory,r[0],r[1],r[2]);
    case 332:return readLink(r[0],r[1],r[2],r[3]);
    case 41:return duplicate(r[0],0,false,false);
    case 42:return createPipe(r[0],0);
    case 385:return createMemoryFile(r[0],r[1]);
    case 187:case 239:return sendFile(r);
    case 340:case 342:return spliceFiles(r);
    case 391:return copyFileRange(r);
    case 359:return createPipe(r[0],r[1]);
    case 349:case 355:return signalDescriptor(r);
    case 351:return createEvent(r[0],0);
    case 356:return createEvent(r[0],r[1]);
    case 168:case 336:case 414:return poll(r);
    case 142:case 335:case 413:return selectDescriptors(r);
    case 250:return r[0] && r[0]<=INT32_MAX?createEpoll(0):error(EINVAL);
    case 357:return createEpoll(r[0]);
    case 251:return controlEpoll(r);
    case 252:case 346:case 441:return waitEpoll(r);
    case 350:return createTimer(r[0],r[1]);
    case 353:case 354:case 410:case 411:return updateTimer(r);
    case 63:return duplicate(r[0],r[1],false,true);
    case 358:
        if (r[0]==r[1] || (r[2]&~kCloseOnExec)) return error(EINVAL);
        return duplicate(r[0],r[1],(r[2]&kCloseOnExec)!=0,true);
    case 55:case 221:
        if (number==55 && r[1]>=12 && r[1]<=14) return error(EINVAL);
        return controlDescriptor(r[0],r[1],r[2]);
    case 352: { // fallocate, two aligned signed 64-bit arguments.
        const auto* desc=descriptor(r[0]);
        if (!desc || (desc->file->flags&kPathOnly)) return error(EBADF);
        const auto& file=*desc->file;
        const auto offset=std::uint64_t{r[2]}|(std::uint64_t{r[3]}<<32);
        const auto length=std::uint64_t{r[4]}|(std::uint64_t{r[5]}<<32);
        if (!length || offset>INT64_MAX || length>INT64_MAX) return error(EINVAL);
        if (!(file.flags&kAccessMode)) return error(EBADF);
        if (file.pipe) return error(ESPIPE);
        if (!file.memory_file) return error(ENODEV);
        return error(file.memory_file->allocate(r[1],offset,length));
    }
    case 92:case 193: {
        const auto length=number==193?(std::uint64_t{r[2]}|(std::uint64_t{r[3]}<<32)):
                          static_cast<std::uint64_t>(std::bit_cast<std::int32_t>(r[1]));
        if (length>INT64_MAX) return error(EINVAL);
        OpenFile file{};
        if (int e=resolvePathFile(kCurrentDirectory,r[0],false,file)) return error(e);
        if (file.kind==FileKind::Directory) return error(EISDIR);
        if (!file.memory_file) return error(file.kind==FileKind::Regular?EROFS:EINVAL);
        if (file.named && !(file.named->mode&0200)) return error(EACCES);
        if (int e=truncateFile(file,length)) return error(e);
        return error(syncFile(file,false));
    }
    case 93:case 194: {
        // ftruncate64 aligns the 64-bit length on the even pair r2:r3.
        const auto length=number==194?(std::uint64_t{r[2]}|(std::uint64_t{r[3]}<<32)):
                          static_cast<std::uint64_t>(std::bit_cast<std::int32_t>(r[1]));
        if (length>INT64_MAX) return error(EINVAL);
        const auto* desc=descriptor(r[0]);
        if (!desc || (desc->file->flags&kPathOnly)) return error(EBADF);
        if (!(desc->file->flags&kAccessMode)) return error(EINVAL);
        return error(truncateFile(*desc->file,length));
    }
    case 397: {
        constexpr auto sync_type=0x6000u;
        if ((r[2]&~(kAtSymlinkNoFollow|kAtNoAutomount|kAtEmptyPath|sync_type)) ||
            (r[2]&sync_type)==sync_type || (r[3]&STATX__RESERVED)) return error(EINVAL);
        OpenFile file{};
        if (const auto e=resolvePathFile(r[0],r[1],r[2]&kAtEmptyPath,file,!(r[2]&kAtSymlinkNoFollow)))
            return error(e);
        return getFileStat(file,r[4],StatLayout::Extended);
    }
    case 106:case 107:case 195:case 196:case 327: {
        const bool relative=number==327;
        if (relative && (r[3]&~(kAtSymlinkNoFollow|kAtEmptyPath|kAtNoAutomount))) return error(EINVAL);
        OpenFile file{};
        const auto failure=resolvePathFile(relative?r[0]:kCurrentDirectory,r[relative?1:0],
                                           relative && (r[3]&kAtEmptyPath),file,
                                           number!=107 && number!=196 && !(relative && (r[3]&kAtSymlinkNoFollow)));
        return failure?error(failure):getFileStat(file,r[relative?2:1],
                                                  number<195?StatLayout::Legacy:StatLayout::Wide);
    }
    case 33:case 334:case 439: {
        const bool relative=number!=33;
        const auto modes=r[relative?2:1];
        const auto flags=number==439?r[3]:0;
        if ((modes&~7u) || (flags&~(kAtSymlinkNoFollow|kAtEffectiveAccess|kAtEmptyPath))) return error(EINVAL);
        OpenFile file{};
        if (const auto failure=resolvePathFile(relative?r[0]:kCurrentDirectory,r[relative?1:0],
                                               flags&kAtEmptyPath,file,!(flags&kAtSymlinkNoFollow)))
            return error(failure);
        if (file.kind==FileKind::Link) return 0;
        const auto permissions=file.kind==FileKind::Directory?(directoryInfo(file.path).mode>>6)&7u:
            file.named?(file.named->mode>>6)&7u:
            ((file.kind==FileKind::Regular || file.kind==FileKind::Random || file.kind==FileKind::ProcText)?4u:6u);
        return (modes&~permissions)?error(EACCES):0;
    }
    case 99:case 266: {
        const bool wide=number==266;
        if (wide && r[1]!=88) return error(EINVAL);
        OpenFile file{};
        if (const auto failure=resolvePathFile(kCurrentDirectory,r[0],false,file)) return error(failure);
        return getFileSystemStat(r[wide?2:1],wide,writableVolume(file));
    }
    case 3:case 4:case 6:case 19:case 54:case 100:case 108:case 140:case 141:case 145:case 146:
    case 180:case 181:case 197:case 217:case 267:case 361:case 362:case 392:case 393:
        break;
    default:return std::nullopt;
    }

    auto* desc=descriptor(r[0]);
    if (!desc) return error(EBADF);
    auto& file=*desc->file;
    switch (number) {
    case 3:case 4:case 145:case 146:case 180:case 181:case 361:case 362:case 392:case 393: {
        const bool write=number==4 || number==146 || number==181 || number==362 || number==393;
        const bool vector=number==145 || number==146 || number>=361;
        const bool v2=number==392 || number==393;
        // Scalar pread64/pwrite64 align the offset to r4:r5. Vector calls
        // take two separate words in r3:r4, leaving r5 for the v2 flags.
        const unsigned lo=vector?3:4;
        auto offset=std::uint64_t{r[lo]}|(std::uint64_t{r[lo+1]}<<32);
        const bool positioned=number>=180 && !(v2 && offset==UINT64_MAX);
        if (positioned && offset>INT64_MAX) return error(EINVAL);
        if ((file.flags&kPathOnly) || (write?(file.flags&kAccessMode)==0:(file.flags&kAccessMode)==kWriteOnly))
            return error(EBADF);
        if (positioned && (file.kind==FileKind::Input || file.kind==FileKind::Output || file.kind==FileKind::Error ||
                           file.pipe || file.udp || file.hasRecords() || file.kind==FileKind::Epoll))
            return error(ESPIPE);
        const auto operation=vector?(write?146u:145u):(write?4u:3u);
        PendingTransfer pending{desc->file,operation,r[1],r[2],r[0]};
        if (vector) {
            if (const auto failure=importVectors(pending)) return error(failure);
            if (v2 && r[5]) return error(EOPNOTSUPP);
        }
        if (file.udp) return startDatagram(std::move(pending));
        if (positioned)
            return vector?transferVector(pending,write,&offset):transfer(file,r[1],r[2],write,&offset);
        const auto result=retryTransfer(pending,currentThread());
        if (result==error(EAGAIN) && (file.pipe || file.hasRecords()) &&
            !(file.flags&kNonblocking))
            return park(0,0,std::nullopt,0,std::move(pending));
        return result;
    }
    case 141:case 217: return readDirectory(file,r[1],r[2],number==217);
    case 6: {
        const int failure=file.named && !(file.flags&kPathOnly)?syncFile(file,false):0;
        if (file.memory_file && !(file.flags&kPathOnly)) file.memory_file->locks_.clear();
        *desc={};
        return error(failure);
    }
    case 54: { // ioctl on virtual descriptors.
        if (file.flags&kPathOnly) return error(EBADF);
        std::array<std::uint8_t,4> word{};
        if (r[1]==FIONBIO) {
            if (!memory_.read(r[2],word)) return error(EFAULT);
            file.flags=(file.flags&~kNonblocking)|(readWord(word)?kNonblocking:0);
            return 0;
        }
        if (file.udp && r[1]==FIONREAD) return udpAvailable(file,r[2]);
        if (r[1]!=FIONREAD || (!file.pipe && !file.memory_file && file.kind!=FileKind::Regular && file.kind!=FileKind::Input))
            return error(ENOTTY);
        const auto remaining=file.pipe?file.pipe->size:(file.offset<file.length()?file.length()-file.offset:0);
        writeLittleEndian(word,std::min<std::uint64_t>(remaining,INT32_MAX));
        return memory_.write(r[2],word)?0:error(EFAULT);
    }
    case 19: {
        if (const int failure=seekFile(file,std::bit_cast<std::int32_t>(r[1]),r[2])) return error(failure);
        return file.offset>INT32_MAX?error(EOVERFLOW):static_cast<std::uint32_t>(file.offset);
    }
    case 140: {
        if (!memory_.access(r[3],8,Write)) return error(EFAULT);
        const auto offset=std::bit_cast<std::int64_t>((std::uint64_t{r[1]}<<32)|r[2]);
        if (const int failure=seekFile(file,offset,r[4])) return error(failure);
        std::array<std::uint8_t,8> output{};
        writeLittleEndian(output,file.offset);
        return memory_.write(r[3],output)?0:error(EFAULT);
    }
    case 108:case 197:return getFileStat(file,r[1],number==108?StatLayout::Legacy:StatLayout::Wide);
    case 100:return getFileSystemStat(r[1],false,writableVolume(file));
    case 267:return r[1]==88?getFileSystemStat(r[2],true,writableVolume(file)):error(EINVAL);
    default:return std::nullopt;
    }
}
}
