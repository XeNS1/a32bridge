#pragma once
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <fcntl.h>
#include <span>
#include <sys/stat.h>
#include <unistd.h>

// Only fixed host-side filenames enter these helpers. Never pass in a
// guest pathname. Callers own a checked, private application directory.
namespace a32bridge::private_file {
constexpr int directoryFlags=O_DIRECTORY|O_CLOEXEC|O_RDONLY|O_NOFOLLOW;
constexpr char volume[]="app_a32bridge";

struct Fd {
    int value=-1;
    Fd()=default;
    explicit Fd(int fd):value(fd) {}
    Fd(const Fd&)=delete;
    Fd& operator=(const Fd&)=delete;
    ~Fd() { if (value!=-1) ::close(value); }
    bool ownedDirectory(bool privateOnly) const {
        struct stat s{};
        return value!=-1 && !fstat(value,&s) && S_ISDIR(s.st_mode) && s.st_uid==geteuid() &&
               (!privateOnly || !(s.st_mode&0077));
    }
};

inline int publishAt(int directory,const char* destination,unsigned& next,
                     std::span<const std::uint8_t> bytes) noexcept {
    char name[64];
    Fd fd;
    for (unsigned attempt=0;attempt<64;++attempt) {
        std::snprintf(name,sizeof name,".staging-%u-%u",unsigned(getpid()),next++);
        fd.value=openat(directory,name,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
        if (fd.value!=-1 || errno!=EEXIST) break;
    }
    if (fd.value<0) return errno;
    int failure=0;
    while (!bytes.empty()) {
        const auto n=write(fd.value,bytes.data(),bytes.size());
        if (n<0 && errno==EINTR) continue;
        if (n<=0) { failure=n<0?errno:EIO; break; }
        bytes=bytes.subspan(static_cast<std::size_t>(n));
    }
    if (!failure && fdatasync(fd.value)) failure=errno;
    if (close(fd.value) && !failure) failure=errno;
    fd.value=-1;
    if (!failure && renameat(directory,name,directory,destination)) failure=errno;
    if (failure) unlinkat(directory,name,0);
    return failure;
}
}
