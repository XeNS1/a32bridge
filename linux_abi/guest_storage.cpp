#include "guest_storage.h"
#include "private_file.h"

#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <stdexcept>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace a32bridge {
namespace {
using private_file::directoryFlags;
using private_file::volume;
using private_file::Fd;
constexpr char imageName[]="profile.a32";

class PrivateStorage final:public GuestStorage {
    Fd directory_;
    unsigned next_=0;
public:
    explicit PrivateStorage(const std::string& app) {
        Fd parent(open(app.c_str(),directoryFlags));
        if (!parent.ownedDirectory(false)) throw std::runtime_error("invalid app storage owner");
        if (mkdirat(parent.value,volume,0700) && errno!=EEXIST)
            throw std::runtime_error("cannot create app profile");
        directory_.value=openat(parent.value,volume,directoryFlags);
        if (!directory_.ownedDirectory(true)) throw std::runtime_error("invalid app profile directory");
        if (flock(directory_.value,LOCK_EX|LOCK_NB))
            throw std::runtime_error("app profile busy");
    }

    std::vector<std::uint8_t> load() override {
        Fd fd(openat(directory_.value,imageName,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK));
        if (fd.value<0 && errno==ENOENT) return {};
        struct stat s{};
        if (fd.value<0 || fstat(fd.value,&s) || !S_ISREG(s.st_mode) || s.st_uid!=geteuid() ||
            s.st_nlink!=1 || (s.st_mode&0077) || s.st_size<=0 || std::uint64_t(s.st_size)>maxBytes)
            throw std::runtime_error("invalid app profile image");
        std::vector<std::uint8_t> data(static_cast<std::size_t>(s.st_size));
        for (std::size_t pos=0;pos<data.size();) {
            const auto n=read(fd.value,data.data()+pos,data.size()-pos);
            if (n<0 && errno==EINTR) continue;
            if (n<=0) throw std::runtime_error("cannot read app profile");
            pos+=static_cast<std::size_t>(n);
        }
        return data;
    }

    int publish(std::span<const std::uint8_t> bytes) noexcept override {
        if (bytes.empty() || bytes.size()>maxBytes) return EFBIG;
        return private_file::publishAt(directory_.value,imageName,next_,bytes);
    }

    int sync() noexcept override { return fsync(directory_.value)?errno:0; }
};
}

std::shared_ptr<GuestStorage> privateGuestStorage(const std::string& app) {
    return std::make_shared<PrivateStorage>(app);
}
}
