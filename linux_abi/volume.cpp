#include "arm_eabi.h"
#include "guest_storage.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <stdexcept>

namespace a32bridge {
namespace {
using Bytes=std::span<const std::uint8_t>;
constexpr std::array<std::uint8_t,8> header={'A','3','2','V',1,0,0,0};

// CRC-32/ISO-HDLC. Storage is private to the application. This checksum
// detects torn or corrupt data and is not used to authenticate the caller.
std::uint32_t checksum(Bytes bytes) {
    static constexpr auto table=[] {
        std::array<std::uint32_t,256> t{};
        for (unsigned i=0;i<t.size();++i) {
            auto x=i;
            for (unsigned k=0;k<8;++k) x=(x>>1)^((x&1)?0xedb88320u:0u);
            t[i]=x;
        }
        return t;
    }();
    auto crc=~0u;
    for (auto value:bytes) crc=(crc>>8)^table[(crc^value)&255];
    return ~crc;
}

void check(bool ok) {
    if (!ok) throw std::runtime_error("invalid private guest filesystem");
}

struct Reader {
    Bytes bytes;
    Bytes take(std::size_t n) {
        check(n<=bytes.size());
        auto result=bytes.first(n);
        bytes=bytes.subspan(n);
        return result;
    }
    std::uint64_t number(unsigned n) {
        std::uint64_t result=0;
        unsigned shift=0;
        for (auto x:take(n)) { result|=std::uint64_t{x}<<shift;shift+=8; }
        return result;
    }
};

struct Writer {
    std::vector<std::uint8_t> bytes;
    void append(Bytes data) {
        check(data.size()<=GuestStorage::maxBytes-bytes.size());
        bytes.insert(bytes.end(),data.begin(),data.end());
    }
    void number(std::uint64_t value,unsigned n) {
        check(n<=GuestStorage::maxBytes-bytes.size());
        for (;n;--n) { bytes.push_back(static_cast<std::uint8_t>(value));value>>=8; }
        check(!value);
    }
    void entry(std::string_view path,unsigned mode) {
        number(path.size(),2);
        number(mode,2);
        append({reinterpret_cast<const std::uint8_t*>(path.data()),path.size()});
    }
};

std::string_view parent(std::string_view path) {
    return path.substr(0,std::max<std::size_t>(1,path.rfind('/')));
}
}

int ArmEabi::publishMappings(std::uint32_t address,std::uint64_t end,bool durable) {
    for (std::uint64_t at=address;at<end;) {
        const auto range=memory_.nextMapping(static_cast<std::uint32_t>(at),end);
        if (!range) break;
        if (const auto& label=range->label;label && label->source && label->shared && label->may_write)
            return publishVolume(durable);
        at=range->end;
    }
    return 0;
}

void ArmEabi::restoreVolume() {
    const auto data=storage_->load();
    if (data.empty()) return;
    check(data.size()>=20 && data.size()<=GuestStorage::maxBytes);
    const auto payload=Bytes{data}.first(data.size()-4);
    check(checksum(payload)==Reader{Bytes{data}.last(4)}.number(4));
    Reader in{payload};
    check(std::ranges::equal(in.take(header.size()),header));
    const auto dirs=in.number(4),files=in.number(4);
    check(dirs+files<=nodeLimit);
    for (std::size_t i=0;i<dirs+files;++i) {
        const bool directory=i<dirs;
        const auto length=in.number(2);
        const auto mode=unsigned(in.number(2));
        check(length>1 && length<4096 && length<=nameLimit-directory_name_bytes_);
        const auto name=in.take(length);
        std::string path{reinterpret_cast<const char*>(name.data()),name.size()};
        const auto leaf=std::string_view{path}.substr(path.rfind('/')+1);
        check(path.front()=='/' && path.find('\0')==path.npos && !leaf.empty() && leaf.size()<=255 &&
              leaf!=".." && leaf!="." && mode<=(directory?01777u:0777u) && !resolveFile(path,false));
        // Only a root explicitly mounted with this storage, or a previously
        // validated child, can be the parent. Never interpret a host path.
        const auto base=directories_.find(parent(path));
        check(base!=directories_.end() && base->second.root && base->second.root->storage==storage_);
        directory_name_bytes_+=length;
        if (directory) {
            directories_.emplace(path,Directory{0x2000000u+directories_.size(),mode,true,2,base->second.root});
            ++restored_directories_;
            continue;
        }
        const auto stamp=in.number(8),size=in.number(8),count=in.number(4);
        check(size<=INT64_MAX && count<=file_budget_->available && stamp<=INT64_MAX);
        auto file=std::make_shared<MemoryFile>(file_budget_,path,false);
        file->size_=size;
        std::uint64_t previous=0;
        for (std::size_t page=0;page<count;++page) {
            const auto slot=in.number(8);
            const auto index=slot>>1;
            check(index<=std::uint64_t(INT64_MAX)/kGuestPageSize && (!page || index>previous));
            previous=index;
            MemoryFile::Page* target=nullptr;
            check(!file->ensurePage(index,target));
            if (slot&1u) {
                const auto bytes=in.take(kGuestPageSize);
                std::copy(bytes.begin(),bytes.end(),target->bytes.begin());
                target->initialized=true;
            }
        }
        file->restored(stamp);
        named_files_.emplace(path,std::make_shared<NamedFile>(NamedFile{path,next_memory_inode_++,mode,file}));
    }
    check(in.bytes.empty());
}

int ArmEabi::publishVolume(bool durable) noexcept {
    if (!storage_) return 0;
    try {
        const auto persistent=[&](const auto& pair) {
            const auto& dir=directoryInfo(parent(pair.first));
            return dir.root && dir.root->storage==storage_;
        };
        const auto changed=[&](const auto& pair) {
            return persistent(pair) && (pair.second->data->dirty() ||
                                        (pair.second->data->mapped_for_write_ && memory_.hasSharedMapping(*pair.second->data)));
        };
        if (!namespace_dirty_ && std::none_of(named_files_.begin(),named_files_.end(),changed))
            return durable?storage_->sync():0;
        const auto subdirectory=[&](const auto& pair) {
            const auto* root=pair.second.root;
            return root && root->storage==storage_ && pair.first!=root->path;
        };
        Writer out;
        out.bytes.reserve(4096);
        out.append(header);
        out.number(std::count_if(directories_.begin(),directories_.end(),subdirectory),4);
        out.number(std::count_if(named_files_.begin(),named_files_.end(),persistent),4);
        for (const auto& row:directories_) if (subdirectory(row))
            out.entry(row.first,row.second.mode);
        for (const auto& row:named_files_) if (persistent(row)) {
            const auto& node=*row.second;
            const auto& file=*node.data;
            out.entry(row.first,node.mode);
            out.number(file.modifiedNanos(),8);
            out.number(file.size(),8);
            out.number(file.pages_.size(),4);
            for (const auto& [index,page]:file.pages_) {
                out.number((index<<1)|unsigned(page->initialized),8);
                if (page->initialized) out.append(page->bytes);
            }
        }
        out.number(checksum(out.bytes),4);
        if (const int e=storage_->publish(out.bytes)) return e;
        namespace_dirty_=false;
        for (const auto& row:named_files_) if (persistent(row)) row.second->data->published();
        // rename committed the image. A delayed directory sync failure can
        // only be reported to the synchronizing caller, never rolled back.
        const int result=storage_->sync();
        return durable?result:0;
    } catch (const std::bad_alloc&) { return ENOMEM; }
      catch (...) { return EIO; }
}

int ArmEabi::syncFile(const OpenFile& file,bool durable) noexcept {
    if (!storage_ || (!file.named && file.kind!=FileKind::Directory)) return 0;
    if (file.named && !file.named->linked) return 0;
    const auto path=file.named?parent(file.displayPath()):file.path;
    const auto pos=directories_.find(path);
    if (pos==directories_.end() || !pos->second.root || !pos->second.root->storage) return 0;
    if (!durable && file.named && !file.memory_file->dirty() &&
        !(file.memory_file->mapped_for_write_ && memory_.hasSharedMapping(*file.memory_file))) return 0;
    return publishVolume(durable);
}
}
