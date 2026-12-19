// ARM EABI Internet datagrams. Only an opted-in application bridge can
// allocate them. The host fd never enters guest memory. Even a guest
// blocking receive must leave the executor free for the render thread.
#include "arm_eabi.h"
#include <algorithm>
#include <bit>
#include <cerrno>
#include <ctime>
#include <netinet/in.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

namespace a32bridge {
namespace {
using Word=std::uint32_t;
static_assert(std::endian::native==std::endian::little && sizeof(sockaddr_in)==16 &&
              sizeof(sockaddr_in6)==28 && sizeof(socklen_t)==4 && sizeof(int)==4);
constexpr Word nonblock=04000,cloexec=02000000;
constexpr Word maxPacket=65535;
template<class T> auto bytes(T& obj) {
    return std::span<std::uint8_t>{reinterpret_cast<std::uint8_t*>(&obj),sizeof(obj)};
}
struct Address {
    sockaddr_storage addr{};
    socklen_t length=sizeof(addr);
    sockaddr* ptr() { return reinterpret_cast<sockaddr*>(&addr); }
    int load(GuestMemory& m,Word p,Word len,bool disconnect=false) {
        if (len<2 || len>sizeof(addr)) return EINVAL;
        if (!m.read(p,bytes(addr).first(len))) return EFAULT;
        switch (addr.ss_family) {
        case AF_INET:if (len<sizeof(sockaddr_in)) return EINVAL;break;
        case AF_INET6:if (len<24) return EINVAL;break;
        case AF_UNSPEC:if (disconnect) break;[[fallthrough]];
        default:return EAFNOSUPPORT;
        }
        length=len;
        return 0;
    }
    int store(GuestMemory& m,Word p,Word lenp) {
        Word room=0;
        if (!m.read(lenp,bytes(room))) return EFAULT;
        if (room>INT32_MAX) return EINVAL;
        if (length>sizeof(addr)) return EOVERFLOW;
        if (room && !m.write(p,bytes(addr).first(std::min(room,length)))) return EFAULT;
        return m.write(lenp,bytes(length))?0:EFAULT;
    }
};
bool integerOption(Word level,Word option) {
    if (level==SOL_SOCKET) switch (option) {
    case SO_TYPE:case SO_ERROR:case SO_BROADCAST:case SO_REUSEADDR:case SO_REUSEPORT:
    case SO_RCVBUF:case SO_SNDBUF:case SO_DONTROUTE:case SO_KEEPALIVE:return true;
    }
    if (level==IPPROTO_IP) return option==IP_TTL || option==IP_TOS || option==IP_MTU_DISCOVER;
    if (level==IPPROTO_IPV6) return option==IPV6_V6ONLY || option==IPV6_UNICAST_HOPS;
    return false;
}
}
struct ArmEabi::UdpSocket {
    int fd=-1;
    ~UdpSocket() { if (fd>=0) ::close(fd); }
    UdpSocket()=default;
    UdpSocket(const UdpSocket&)=delete;
    UdpSocket& operator=(const UdpSocket&)=delete;
};

Word ArmEabi::udpSyscall(const std::array<Word,16>& r) {
    const auto nr=r[7];
    if (nr==281) {
        if (r[0]!=AF_INET && r[0]!=AF_INET6) return error(EAFNOSUPPORT);
        if ((r[1]&~(nonblock|cloexec))!=SOCK_DGRAM) return error(ESOCKTNOSUPPORT);
        if (r[2] && r[2]!=IPPROTO_UDP) return error(EPROTONOSUPPORT);
        auto file=std::make_shared<OpenFile>(OpenFile{FileKind::Datagram,2|(r[1]&nonblock)});
        file->udp=std::make_shared<UdpSocket>();
        file->udp->fd=::socket(r[0],SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,IPPROTO_UDP);
        if (file->udp->fd<0) return error(errno);
        file->inode=next_memory_inode_++;
        return installDescriptor(0,std::move(file),r[1]&cloexec);
    }
    if (nr==288) return error(EOPNOTSUPP);
    auto* d=descriptor(r[0]);
    if (!d) return error(EBADF);
    if (!d->file->udp) return error(ENOTSOCK);
    const auto fd=d->file->udp->fd;
    Address addr;
    switch (nr) {
    case 282:case 283: {
        if (auto e=addr.load(memory_,r[1],r[2],nr==283)) return error(e);
        const int rc=nr==282?::bind(fd,addr.ptr(),addr.length): ::connect(fd,addr.ptr(),addr.length);
        return rc<0?error(errno):0;
    }
    case 286:case 287: {
        const int rc=nr==286?::getsockname(fd,addr.ptr(),&addr.length): ::getpeername(fd,addr.ptr(),&addr.length);
        return rc<0?error(errno):error(addr.store(memory_,r[1],r[2]));
    }
    case 289:case 290:case 291:case 292: {
        const bool send=nr<=290;
        const Word allowed=MSG_DONTWAIT|(send?(MSG_NOSIGNAL|MSG_DONTROUTE):(MSG_PEEK|MSG_TRUNC|MSG_WAITALL));
        if (r[3]&~allowed) return error(EOPNOTSUPP);
        PendingTransfer request{d->file,send?4u:3u,r[1],r[2],r[0]};
        request.msg_flags=r[3];
        if (nr==290 || nr==292) { request.peer=r[4];request.peer_length=r[5]; }
        return startDatagram(std::move(request));
    }
    case 293:return ::shutdown(fd,r[1])<0?error(errno):0;
    case 294:case 295: {
        const bool set=nr==294;
        // ARM32's legacy struct timeval has two signed 32-bit fields.
        const bool timeout=r[1]==SOL_SOCKET && (r[2]==20 || r[2]==21);
        if (!timeout && !integerOption(r[1],r[2])) return error(ENOPROTOOPT);
        const int option=timeout?(r[2]==20?SO_RCVTIMEO:SO_SNDTIMEO):int(r[2]);
        Word length=r[4];
        if (!set && !memory_.read(r[4],bytes(length))) return error(EFAULT);
        if (length>INT32_MAX) return error(EINVAL);
        std::array<int32_t,2> value{};
        const Word width=timeout?8:4;
        if (set) {
            if (length<width) return error(EINVAL);
            if (!memory_.read(r[3],bytes(value).first(width))) return error(EFAULT);
            if (timeout) {
                const timeval tv{value[0],value[1]};
                return ::setsockopt(fd,SOL_SOCKET,option,&tv,sizeof tv)<0?error(errno):0;
            }
            return ::setsockopt(fd,r[1],option,value.data(),4)<0?error(errno):0;
        }
        if (timeout) {
            timeval tv{};
            socklen_t n=sizeof tv;
            if (::getsockopt(fd,SOL_SOCKET,option,&tv,&n)<0) return error(errno);
            value={int32_t(tv.tv_sec),int32_t(tv.tv_usec)};
        } else {
            socklen_t n=4;
            if (::getsockopt(fd,r[1],option,value.data(),&n)<0) return error(errno);
        }
        length=std::min(length,width);
        if (length && !memory_.write(r[3],bytes(value).first(length))) return error(EFAULT);
        return memory_.write(r[4],bytes(length))?0:error(EFAULT);
    }
    default:return error(EOPNOTSUPP);
    }
}

std::uint16_t ArmEabi::udpPoll(const OpenFile& file) {
    pollfd p{file.udp->fd,POLLIN|POLLOUT|POLLPRI,0};
    if (::poll(&p,1,0)<=0) return 0;
    return p.revents|((p.revents&POLLIN)?POLLRDNORM:0)|((p.revents&POLLOUT)?POLLWRNORM:0);
}
Word ArmEabi::udpAvailable(const OpenFile& file,Word address) {
    int n=0;
    if (::ioctl(file.udp->fd,FIONREAD,&n)<0) return error(errno);
    return memory_.write(address,bytes(n))?0:error(EFAULT);
}
Word ArmEabi::startDatagram(PendingTransfer request) {
    const auto result=transferDatagram(request);
    if (result!=error(EAGAIN) || (request.file->flags&nonblock) || (request.msg_flags&MSG_DONTWAIT))
        return result;
    std::optional<Deadline> deadline;
    const auto which=request.number==4 || request.number==146?SO_SNDTIMEO:SO_RCVTIMEO;
    timeval tv{};
    socklen_t n=sizeof tv;
    if (::getsockopt(request.file->udp->fd,SOL_SOCKET,which,&tv,&n)<0) return error(errno);
    if (tv.tv_sec || tv.tv_usec) {
        timespec now{};
        if (::clock_gettime(CLOCK_MONOTONIC,&now)) return error(errno);
        const auto ns=now.tv_nsec+tv.tv_usec*1000ll;
        deadline=Deadline{std::uint64_t(now.tv_sec)+tv.tv_sec+ns/1000000000,
                          std::uint32_t(ns%1000000000),CLOCK_MONOTONIC};
    }
    return park(0,0,deadline,error(EAGAIN),std::move(request));
}
Word ArmEabi::transferDatagram(PendingTransfer& p) {
    const bool sending=p.number==4 || p.number==146;
    auto& file=*p.file;
    if (sending && p.size>maxPacket) return error(EMSGSIZE);
    // Nonblocking polls of an empty UDP socket are common on each tick.
    if (!sending && !(udpPoll(file)&(POLLIN|POLLERR|POLLHUP))) return error(EAGAIN);
    const auto count=std::min(p.size,maxPacket);
    std::vector<std::uint8_t> packet(count);
    const auto copy=[&](Word size) {
        const auto n=p.vectorized()?p.vectors.size():1;
        for (std::size_t i=0,offset=0;i<n && offset<size;++i) {
            const auto dst=p.buffer(i);
            const auto length=std::min<std::size_t>(dst.size,size-offset);
            if (!length) continue;
            auto part=std::span{packet}.subspan(offset,length);
            if (sending?!memory_.read(dst.address,part):!memory_.write(dst.address,part)) return false;
            offset+=length;
        }
        return true;
    };
    Address peer;
    if (sending) {
        if (p.peer) {
            if (auto e=peer.load(memory_,p.peer,p.peer_length)) return error(e);
        }
        if (!copy(count)) return error(EFAULT);
        const auto n=::sendto(file.udp->fd,packet.data(),count,p.msg_flags|MSG_DONTWAIT|MSG_NOSIGNAL,
                              p.peer?peer.ptr():nullptr,p.peer?peer.length:0);
        if (n<0) return error(errno);
        ++file.write_sequence;
        return Word(n);
    }
    const auto n=::recvfrom(file.udp->fd,packet.data(),count,p.msg_flags|MSG_DONTWAIT,
                            peer.ptr(),&peer.length);
    if (n<0) return error(errno);
    if (!(p.msg_flags&MSG_PEEK)) ++file.read_sequence;
    if (!copy(std::min(count,Word(n)))) return error(EFAULT);
    if (p.peer) {
        if (auto e=peer.store(memory_,p.peer,p.peer_length)) return error(e);
    }
    return Word(n);
}
}
