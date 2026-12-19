#include "arm_eabi.h"

#include <cerrno>

namespace a32bridge {
namespace {
std::string_view parent(std::string_view path) {
    const auto slash=path.rfind('/');
    return path.substr(0,slash?slash:1);
}
}

bool ArmEabi::writableVolume(const OpenFile& file) const {
    return file.memory_file || (file.kind==FileKind::Directory && directoryInfo(file.path).scratch);
}

int ArmEabi::createNamedFile(const std::string& path,unsigned mode,OpenFile& file) {
    const auto dir=directories_.find(parent(path));
    if (dir==directories_.end()) return ENOENT;
    if (!dir->second.scratch) return EROFS;
    if ((dir->second.mode&0300)!=0300) return EACCES;
    if (restored_directories_+created_directories+named_files_.size()>=nodeLimit ||
        path.size()>nameLimit-directory_name_bytes_) return ENOSPC;
    try {
        auto data=std::make_shared<MemoryFile>(file_budget_,path,false);
        data->trackChanges();
        auto entry=std::make_shared<NamedFile>(NamedFile{
            path,next_memory_inode_,mode&0777u&~creation_mask_,data});
        if (!named_files_.emplace(path,entry).second) return EEXIST;
        ++next_memory_inode_;
        directory_name_bytes_+=path.size();
        file=OpenFile{FileKind::MemFile,0,{},0,entry->inode,data->path(),{},data,entry};
        return 0;
    } catch (const std::bad_alloc&) { return ENOMEM; }
}

int ArmEabi::truncateFile(OpenFile& file,std::uint64_t size) {
    if (!file.memory_file) return EINVAL;
    const auto old=file.length();
    if (const auto failure=file.memory_file->truncate(size)) return failure;
    if (size<old && file.memory_file.use_count()>1) memory_.truncateMappings(*file.memory_file);
    return 0;
}

std::uint32_t ArmEabi::unlinkFile(std::uint32_t dirfd,std::uint32_t address,unsigned flags) {
    constexpr unsigned removeDirectory=0x200;
    if (flags&~removeDirectory) return error(EINVAL);
    std::string path;
    if (const auto e=readPath(dirfd,address,path)) return error(e);
    const auto entry=resolveFile(path,false);
    if (!entry) return error(ENOENT);
    if (flags&removeDirectory) return error(entry->kind==FileKind::Directory?EOPNOTSUPP:ENOTDIR);
    if (entry->kind==FileKind::Directory) return error(EISDIR);
    if (!entry->named) return error(EROFS);
    if ((directoryInfo(parent(path)).mode&0300)!=0300) return error(EACCES);
    std::string deleted;
    try { deleted=path+" (deleted)"; }
    catch (const std::bad_alloc&) {return error(ENOMEM);}
    auto previous=named_files_.extract(path);
    if (directoryInfo(parent(path)).root->storage) {
        namespace_dirty_=true;
        if (int e=publishVolume()) {
            named_files_.insert(std::move(previous));
            return error(e);
        }
    }
    entry->named->name.swap(deleted);
    entry->named->linked=false;
    directory_name_bytes_-=path.size();
    return 0;
}

std::uint32_t ArmEabi::renameFile(std::uint32_t from,std::uint32_t source,std::uint32_t to,
                                  std::uint32_t destination,unsigned flags) {
    constexpr unsigned noReplace=1;
    if (flags&~noReplace) return error(EINVAL);
    std::string oldName,newName;
    if (const auto e=readPath(from,source,oldName)) return error(e);
    if (const auto e=readPath(to,destination,newName)) return error(e);
    const auto item=resolveFile(oldName,false);
    if (!item) return error(ENOENT);
    if (!item->named) return error(item->kind==FileKind::Directory?EOPNOTSUPP:EROFS);
    const auto existing=resolveFile(newName,false);
    if (existing && (flags&noReplace)) return error(EEXIST);
    if (oldName==newName) return 0;
    if (existing && existing->kind==FileKind::Directory) return error(EISDIR);
    if (existing && !existing->named) return error(EROFS);
    const auto& a=directoryInfo(parent(oldName));
    const auto& b=directoryInfo(parent(newName));
    if (!b.scratch) return error(EROFS);
    if (a.root!=b.root) return error(EXDEV);
    if ((a.mode&b.mode&0300)!=0300) return error(EACCES);
    const auto bytes=directory_name_bytes_-oldName.size()+(existing?0:newName.size());
    if (bytes>nameLimit) return error(ENOSPC);
    // Publish the new link only once its storage has been allocated. FDs
    // for a replaced target continue to refer to the displaced object.
    try {
        std::string deleted;
        if (existing) deleted=newName+" (deleted)";
        named_files_.insert_or_assign(newName,item->named);
        auto previous=named_files_.extract(oldName);
        if (a.root->storage) {
            namespace_dirty_=true;
            if (int e=publishVolume()) {
                if (existing) named_files_.at(newName)=existing->named;
                else named_files_.erase(newName);
                named_files_.insert(std::move(previous));
                return error(e);
            }
        }
        if (existing) {
            existing->named->name.swap(deleted);
            existing->named->linked=false;
        }
        item->named->name.swap(newName);
        directory_name_bytes_=bytes;
        return 0;
    } catch (const std::bad_alloc&) { return error(ENOMEM); }
}

}
