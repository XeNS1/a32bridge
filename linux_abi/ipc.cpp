#include "arm_eabi.h"
#include "arm_wire.h"

#include <algorithm>
#include <bit>
#include <cerrno>
#include <ctime>
#include <fcntl.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <type_traits>
#include <utility>
#include <unistd.h>

namespace a32bridge {
namespace {
using arm_wire::packWords;
using arm_wire::unpackWord;
constexpr std::uint64_t kLargestEventValue=UINT64_MAX-1;
constexpr std::size_t kEpollEventSize=16; // ARM EABI u32 events, padding, and u64 data.
constexpr std::size_t kDefaultPipePages=16;
constexpr std::uint32_t kMaxPipeBytes=1024*1024;
}

ArmEabi::Pipe::Pipe(std::shared_ptr<PipeBudget> account,std::size_t slots)
    :budget{std::move(account)},pages(slots) {
    budget->available-=slots;
}

ArmEabi::Pipe::~Pipe() {
    budget->available+=pages.size();
}

void ArmEabi::Pipe::consume(std::uint32_t length) {
    auto& front=at(0);
    front.begin+=length;
    size-=length;
    if (front.begin==front.end) {
        front.borrowed.reset();
        // A duplicate or a partial transfer may outlive this slot. In that
        // case the next writer must allocate a different backing page.
        if (front.data.use_count()>1) front.data.reset();
        head=(head+1)%pages.size();
        --used;
    }
}

std::uint32_t ArmEabi::Pipe::resize(std::uint32_t bytes) {
    if (bytes>(1u<<31)) return error(EINVAL);
    if (bytes>kMaxPipeBytes) return error(EPERM);
    const auto slots=std::bit_ceil(std::max(bytes,kGuestPageSize))/kGuestPageSize;
    if (slots==pages.size()) return capacity();
    if (slots<used) return error(EBUSY);
    if (slots>budget->available+pages.size()) return error(EPERM);
    const bool was_full=full();
    std::vector<Page> replacement(slots);
    for (std::size_t i=0;i<used;++i) replacement[i]=std::move(at(i));
    budget->available+=pages.size();
    budget->available-=slots;
    pages=std::move(replacement);
    head=0;
    if (was_full && !full()) {
        if (const auto file=writer.lock()) ++file->write_sequence;
    }
    return capacity();
}

std::uint32_t ArmEabi::createPipe(std::uint32_t address,std::uint32_t flags) {
    if (flags&~(O_NONBLOCK|O_CLOEXEC)) return error(EINVAL);
    if (!memory_.access(address,8,Write)) return error(EFAULT);
    const auto empty=[](const Descriptor& desc) { return !desc.file; };
    const auto reader_slot=std::find_if(descriptors_.begin(),descriptors_.end(),empty);
    if (reader_slot==descriptors_.end()) return error(EMFILE);
    const auto writer_slot=std::find_if(reader_slot+1,descriptors_.end(),empty);
    if (writer_slot==descriptors_.end()) return error(EMFILE);
    if (!pipe_budget_) pipe_budget_=std::make_shared<PipeBudget>();
    if (pipe_budget_->available<2) return error(ENFILE);
    const auto slots=pipe_budget_->available<kDefaultPipePages?2:kDefaultPipePages;
    auto pipe=std::make_shared<Pipe>(pipe_budget_,slots);
    auto reader=std::make_shared<OpenFile>(OpenFile{FileKind::PipeRead,flags&O_NONBLOCK});
    auto writer=std::make_shared<OpenFile>(OpenFile{FileKind::PipeWrite,(flags&O_NONBLOCK)|O_WRONLY});
    pipe->reader=reader;
    pipe->writer=writer;
    reader->pipe=pipe;
    writer->pipe=std::move(pipe);
    reader->path=writer->path="pipe:[guest]";
    const bool close_on_exec=flags&O_CLOEXEC;
    *reader_slot={std::move(reader),close_on_exec};
    *writer_slot={std::move(writer),close_on_exec};
    const std::array<std::uint64_t,2> fds{
        static_cast<std::uint64_t>(reader_slot-descriptors_.begin()),
        static_cast<std::uint64_t>(writer_slot-descriptors_.begin())};
    memory_.write(address,packWords<4>(fds));
    return 0;
}

std::uint32_t ArmEabi::createEvent(std::uint32_t initial,std::uint32_t flags) {
    if (flags&~(EFD_NONBLOCK|EFD_CLOEXEC|EFD_SEMAPHORE)) return error(EINVAL);
    auto file=std::make_shared<OpenFile>(OpenFile{FileKind::Event,(flags&EFD_NONBLOCK)|O_RDWR});
    file->event_value=initial;
    file->semaphore=(flags&EFD_SEMAPHORE)!=0;
    file->path="anon_inode:[eventfd]";
    return installDescriptor(0,std::move(file),(flags&EFD_CLOEXEC)!=0);
}

template<class Byte>
bool ArmEabi::copyPipeBuffer(PendingTransfer& pending,std::span<Byte> bytes) {
    auto index=pending.segment;
    auto skip=pending.segment_offset;
    const auto count=bytes.size();
    while (!bytes.empty()) {
        const auto buffer=pending.buffer(index);
        const auto chunk=std::min<std::size_t>(buffer.size-skip,bytes.size());
        if (chunk) {
            const auto address=buffer.address+skip;
            const auto slice=bytes.first(chunk);
            if constexpr (std::is_const_v<Byte>) {
                if (!memory_.write(address,slice)) return false;
            } else if (!memory_.read(address,slice)) return false;
            bytes=bytes.subspan(chunk);
            skip+=chunk;
        }
        if (skip==buffer.size) { ++index;skip=0; }
    }
    pending.transferred+=count;
    pending.segment=index;
    pending.segment_offset=skip;
    return true;
}

void ArmEabi::signalBrokenPipe(std::uint32_t tid) {
    // This can be a retry by the scheduler on behalf of another thread.
    constexpr std::uint32_t broken_pipe=13;
    const auto info=arm_signal::signalInfo(broken_pipe,false,process_id_,::getuid());
    sendSignal(tid,broken_pipe,false,&info);
}

std::uint32_t ArmEabi::transferPipe(PendingTransfer& pending,std::uint32_t tid) {
    const auto& file=*pending.file;
    auto& pipe=*file.pipe;
    if (!pending.size) return 0;
    if (!pending.vectorized() && std::uint64_t{pending.address}+pending.size>(std::uint64_t{1}<<32))
        return error(EFAULT);
    if (file.kind==FileKind::PipeRead) {
        if (!pipe.used) return pipe.writer.expired()?0:error(EAGAIN);
        const bool was_full=pipe.full();
        while (pipe.used && pending.transferred<pending.size) {
            auto& page=pipe.at(0);
            const auto length=std::min(pending.size-pending.transferred,page.end-page.begin);
            if (!copyPipeBuffer(pending,std::span{page.bytes(),length})) break;
            pipe.consume(length);
        }
        if (was_full && !pipe.full()) {
            if (const auto writer=pipe.writer.lock()) ++writer->write_sequence;
        }
        return pending.transferred?pending.transferred:error(EFAULT);
    }
    if (pipe.reader.expired()) {
        signalBrokenPipe(tid);
        return pending.transferred?pending.transferred:error(EPIPE);
    }

    // The first short fragment can merge with the last occupied page. Once
    // blocked, a writer waits for fresh slots and must not merge a second time.
    const auto before=pending.transferred;
    const auto fragment=pending.size%kGuestPageSize;
    if (!pending.tried_merge && fragment && pipe.used) {
        auto& last=pipe.at(pipe.used-1);
        if (!last.borrowed && fragment<=kGuestPageSize-last.end) {
            if (!copyPipeBuffer(pending,std::span{*last.data}.subspan(last.end,fragment)))
                return error(EFAULT);
            last.end+=fragment;
            pipe.size+=fragment;
        }
    }
    pending.tried_merge=true;
    bool fault=false;
    while (!pipe.full() && pending.transferred<pending.size) {
        auto& page=pipe.at(pipe.used);
        if (!page.data) page.data=std::make_shared<std::array<std::uint8_t,kGuestPageSize>>();
        const auto length=std::min(kGuestPageSize,pending.size-pending.transferred);
        if (!copyPipeBuffer(pending,std::span{*page.data}.first(length))) {
            fault=true;
            break;
        }
        page.begin=0;
        page.end=length;
        ++pipe.used;
        pipe.size+=length;
    }
    if (pending.transferred!=before) {
        if (const auto reader=pipe.reader.lock()) ++reader->read_sequence;
    }
    if (fault) return pending.transferred?pending.transferred:error(EFAULT);
    if (pending.transferred==pending.size || ((file.flags&O_NONBLOCK) && pending.transferred))
        return pending.transferred;
    return error(EAGAIN);
}

std::uint32_t ArmEabi::writeEvent(PendingTransfer& pending,IoVector source) {
    auto& file=*pending.file;
    if (source.size<8) return error(EINVAL);
    if (!pending.event_word) {
        std::array<std::uint8_t,8> bytes{};
        if (!memory_.read(source.address,bytes)) return error(EFAULT);
        const auto value=unpackWord(bytes);
        if (value>kLargestEventValue) return error(EINVAL);
        pending.event_word=value;
    }
    if (*pending.event_word>kLargestEventValue-file.event_value) return error(EAGAIN);
    file.event_value+=*pending.event_word;
    pending.event_word.reset();
    ++file.read_sequence;
    return 8;
}

std::uint32_t ArmEabi::readEvent(PendingTransfer& pending) {
    auto& file=*pending.file;
    if (pending.size<8) return error(EINVAL);
    if (!file.event_value) return error(EAGAIN);
    // Linux consumes the counter before copy_to_iter, even on a copy fault.
    const std::uint64_t value=file.semaphore?1:file.event_value;
    file.event_value-=value;
    ++file.write_sequence;
    const auto bytes=packWords<8>(std::array{value});
    auto remaining=std::span<const std::uint8_t>{bytes};
    for (std::size_t index=0;!remaining.empty();++index) {
        const auto dst=pending.buffer(index);
        const auto length=std::min<std::size_t>(dst.size,remaining.size());
        if (length && !memory_.write(dst.address,remaining.first(length))) return error(EFAULT);
        remaining=remaining.subspan(length);
    }
    return 8;
}

std::uint32_t ArmEabi::transferRecords(PendingTransfer& pending,Thread& thread) {
    const bool event=pending.file->kind==FileKind::Event;
    const bool write=pending.number==4 || pending.number==146;
    if (pending.vectorized() && !pending.size) return 0;
    if (event && !write) return readEvent(pending);
    if (!event && write) return error(EINVAL);
    // Linux 6.1 on the target uses scalar callbacks for timerfd/signalfd reads
    // and eventfd writes. Each iovec may block separately, even after success.
    do {
        const auto buffer=pending.buffer(pending.segment);
        std::uint32_t result;
        if (event) result=writeEvent(pending,buffer);
        else if (pending.file->kind==FileKind::Signal)
            result=readSignalDescriptor(thread,pending.file->signal_set,buffer);
        else result=transferTimer(*pending.file,buffer.address,buffer.size);
        if (result==error(EAGAIN) && !(pending.file->flags&O_NONBLOCK)) return result;
        if (result>INT32_MAX) return pending.transferred?pending.transferred:result;
        pending.transferred+=result;
        ++pending.segment;
        if (result<buffer.size) break;
    } while (pending.transferred<pending.size);
    return pending.transferred;
}

std::uint32_t ArmEabi::retryTransfer(PendingTransfer& pending,Thread& thread) {
    const auto number=pending.number;
    auto& file=*pending.file;
    if (file.pipe) return transferPipe(pending,thread.tid);
    if (file.udp) return transferDatagram(pending);
    if (file.hasRecords()) return transferRecords(pending,thread);
    if (number==145 || number==146) return transferVector(pending,number==146);
    return transfer(file,pending.address,pending.size,number==4);
}

std::uint16_t ArmEabi::pollMask(const OpenFile& file,const Thread& thread) const {
    constexpr auto input=POLLIN|POLLRDNORM,output=POLLOUT|POLLWRNORM;
    switch (file.kind) {
    case FileKind::Datagram:return udpPoll(file);
    case FileKind::PipeRead:return (file.pipe->size?input:0)|(file.pipe->writer.expired()?POLLHUP:0);
    case FileKind::PipeWrite:
        return (!file.pipe->full()?output:0)|(file.pipe->reader.expired()?POLLERR:0);
    case FileKind::Event:return (file.event_value?input:0)|(file.event_value<kLargestEventValue?output:0);
    case FileKind::Signal:return (file.signal_set&(thread.pending.mask|process_pending_.mask))?POLLIN:0;
    case FileKind::Timer:
        return file.timer.expirations || (file.timer.next && timeToDeadline(timerDeadline(file.timer)).count()==0)?input:0;
    case FileKind::Epoll:
        return std::any_of(file.interests.begin(),file.interests.end(),[&](const auto& entry) {
            return epollEvents(entry,thread)!=0;
        })?input:0;
    default:return input|output;
    }
}

std::optional<std::uint32_t> ArmEabi::pollReady(const PendingPoll& request,const std::optional<Deadline>& deadline,
                                               bool expired,const Thread& thread) {
    const auto* sets=std::get_if<SelectSets>(&request.output);
    const auto result=sets?selectReady(request,*sets,expired,thread):
                           pollArrayReady(request,std::get<std::uint32_t>(request.output),expired,thread);
    // A read-only timeout does not turn a successful wait into a fault.
    if (result && request.timeout_address)
        writeRemainder(request.timeout_address,*deadline,request.wide,expired,request.timeval());
    return result;
}

std::optional<std::uint32_t> ArmEabi::pollArrayReady(const PendingPoll& request,std::uint32_t base,
                                                    bool expired,const Thread& thread) {
    std::array<std::uint16_t,kDescriptorLimit> results{};
    std::uint32_t ready=0;
    for (std::size_t i=0;i<request.entries.size();++i) {
        const auto entry=request.entries[i];
        if (entry.fd>INT32_MAX) continue;
        const auto* desc=descriptor(entry.fd);
        results[i]=desc?pollMask(*desc->file,thread)&(entry.events|POLLERR|POLLHUP):POLLNVAL;
        if (results[i]) ++ready;
    }
    if (!ready && !expired) return std::nullopt;

    if (!memory_.access(base,8*request.entries.size(),Write)) return error(EFAULT);
    for (std::size_t i=0;i<request.entries.size();++i) {
        const auto address=base+static_cast<std::uint32_t>(i*8+6);
        memory_.write(address,packWords<2>(std::array<std::uint64_t,1>{results[i]}));
    }
    return ready;
}

std::optional<std::uint32_t> ArmEabi::selectReady(const PendingPoll& request,const SelectSets& sets,
                                                 bool expired,const Thread& thread) {
    // select counts ready bits, so one descriptor can contribute more than once.
    std::array<std::array<std::uint8_t,kDescriptorLimit/8>,3> output{};
    constexpr std::array wanted{POLLIN,POLLOUT,POLLPRI};
    constexpr std::array ready_masks{POLLIN|POLLRDNORM|POLLRDBAND|POLLHUP|POLLERR,
                                     POLLOUT|POLLWRNORM|POLLWRBAND|POLLERR,POLLPRI};
    std::uint32_t ready=0;
    for (const auto entry:request.entries) {
        const auto* desc=descriptor(entry.fd);
        if (!desc) return error(EBADF);
        const auto events=pollMask(*desc->file,thread);
        for (std::size_t i=0;i<output.size();++i) {
            if ((entry.events&wanted[i]) && (events&ready_masks[i])) {
                output[i][entry.fd/8]|=1u<<(entry.fd%8);
                ++ready;
            }
        }
    }
    if (!ready && !expired) return std::nullopt;
    for (const auto address:sets.addresses)
        if (address && !memory_.access(address,sets.bytes,Write)) return error(EFAULT);
    for (std::size_t i=0;i<output.size();++i) {
        if (sets.addresses[i]) memory_.write(sets.addresses[i],std::span{output[i]}.first(sets.bytes));
    }
    return ready;
}

int ArmEabi::waitDeadline(std::uint32_t timeout,bool milliseconds,bool wide,std::optional<Deadline>& deadline) {
    if (milliseconds && timeout<=INT32_MAX) {
        timespec now{};
        if (::clock_gettime(CLOCK_MONOTONIC,&now)) return errno;
        const auto nanos=static_cast<std::uint64_t>(now.tv_nsec)+std::uint64_t{timeout}*1000000;
        deadline=Deadline{static_cast<std::uint64_t>(now.tv_sec)+nanos/1000000000,
                          static_cast<std::uint32_t>(nanos%1000000000),CLOCK_MONOTONIC};
    } else if (!milliseconds && timeout) {
        deadline.emplace();
        return readDeadline(timeout,wide?8:4,CLOCK_MONOTONIC,false,*deadline);
    }
    return 0;
}

int ArmEabi::readPollMask(std::uint32_t address,std::uint32_t size,std::optional<std::uint64_t>& mask) const {
    if (!address) return 0;
    if (size!=8) return EINVAL;
    std::array<std::uint8_t,8> bytes{};
    if (!memory_.read(address,bytes)) return EFAULT;
    mask=unpackWord(bytes);
    return 0;
}

std::uint32_t ArmEabi::poll(const std::array<std::uint32_t,16>& r) {
    const bool old=r[7]==168,wide=r[7]==414;
    if (r[1]>kDescriptorLimit) return error(EINVAL);
    std::optional<std::uint64_t> mask;
    if (!old) {
        if (const auto failure=readPollMask(r[3],r[4],mask)) return error(failure);
    }
    std::optional<Deadline> deadline;
    if (const auto failure=waitDeadline(r[2],old,wide,deadline)) return error(failure);
    std::array<std::uint8_t,kDescriptorLimit*8> wire{};
    if (!memory_.read(r[0],std::span{wire}.first(r[1]*8))) return error(EFAULT);
    PendingPoll request{r[0],old?0:r[2],wide,{}};
    request.entries.reserve(r[1]);
    for (std::size_t i=0;i<r[1];++i) {
        const auto entry=std::span{wire}.subspan(i*8,8);
        request.entries.push_back({static_cast<std::uint32_t>(unpackWord(entry.first(4))),
                                   static_cast<std::uint16_t>(unpackWord(entry.subspan(4,2)))});
    }
    return waitPoll(std::move(request),deadline,mask);
}

std::uint32_t ArmEabi::selectDescriptors(const std::array<std::uint32_t,16>& r) {
    const bool timeval=r[7]==142,wide=r[7]==413;
    if (r[0]>INT32_MAX) return error(EINVAL);
    const auto count=std::min<std::uint32_t>(r[0],kDescriptorLimit);
    const auto bytes=((count+31)/32)*4;
    std::optional<Deadline> deadline;
    if (r[4]) {
        deadline.emplace();
        if (const auto failure=readDeadline(r[4],wide?8:4,CLOCK_MONOTONIC,false,*deadline,timeval))
            return error(failure);
    }
    std::optional<std::uint64_t> mask;
    if (!timeval && r[5]) {
        // pselect6 packs a pointer and the kernel mask size into its last argument.
        std::array<std::uint8_t,8> pair{};
        if (!memory_.read(r[5],pair)) return error(EFAULT);
        const auto words=std::bit_cast<std::array<std::uint32_t,2>>(pair);
        if (const auto failure=readPollMask(words[0],words[1],mask)) return error(failure);
    }
    const SelectSets sets{{r[1],r[2],r[3]},bytes,timeval};
    PendingPoll request{sets,r[4],wide,{}};
    std::array<std::array<std::uint8_t,kDescriptorLimit/8>,3> input{};
    for (std::size_t i=0;i<input.size();++i) {
        if (sets.addresses[i] && !memory_.read(sets.addresses[i],std::span{input[i]}.first(bytes)))
            return error(EFAULT);
    }
    for (std::uint32_t index=0;index<bytes;++index) {
        const auto read=input[0][index],write=input[1][index],except=input[2][index];
        unsigned pending=read|write|except;
        while (pending) {
            const auto bit=std::countr_zero(pending);
            const auto fd=index*8+bit;
            if (fd>=count) break;
            const auto flag=1u<<bit;
            const auto events=((read&flag)?POLLIN:0)|((write&flag)?POLLOUT:0)|((except&flag)?POLLPRI:0);
            request.entries.push_back({fd,static_cast<std::uint16_t>(events)});
            pending&=pending-1;
        }
    }
    return waitPoll(std::move(request),deadline,mask);
}

std::uint32_t ArmEabi::waitPoll(PendingPoll request,std::optional<Deadline> deadline,std::optional<std::uint64_t> mask) {
    const bool expired=deadline && timeToDeadline(*deadline)==std::chrono::nanoseconds::zero();
    if (const auto result=pollReady(request,deadline,expired,currentThread())) return *result;
    return park(0,0,deadline,0,std::move(request),mask);
}

std::uint32_t ArmEabi::createEpoll(std::uint32_t flags) {
    if (flags&~EPOLL_CLOEXEC) return error(EINVAL);
    auto file=std::make_shared<OpenFile>(OpenFile{FileKind::Epoll,O_RDWR});
    file->path="anon_inode:[eventpoll]";
    return installDescriptor(0,std::move(file),(flags&EPOLL_CLOEXEC)!=0);
}

std::uint32_t ArmEabi::controlEpoll(const std::array<std::uint32_t,16>& r) {
    const auto* control=descriptor(r[0]);
    const auto* target=descriptor(r[2]);
    if (!control || !target) return error(EBADF);
    if (control->file->kind!=FileKind::Epoll || control->file==target->file ||
        (r[1]!=EPOLL_CTL_ADD && r[1]!=EPOLL_CTL_MOD && r[1]!=EPOLL_CTL_DEL)) return error(EINVAL);
    if (!target->file->pipe && !target->file->hasRecords())
        return error(EPERM);
    auto& interests=control->file->interests;
    std::erase_if(interests,[](const auto& entry) { return entry.target.expired(); });
    const auto found=std::find_if(interests.begin(),interests.end(),[&](const auto& entry) {
        return entry.fd==r[2] && entry.target.lock()==target->file;
    });
    if (r[1]==EPOLL_CTL_DEL) {
        if (found==interests.end()) return error(ENOENT);
        interests.erase(found);
        return 0;
    }
    std::array<std::uint8_t,kEpollEventSize> wire{};
    if (!memory_.read(r[3],wire)) return error(EFAULT);
    constexpr std::uint32_t supported=EPOLLIN|EPOLLOUT|EPOLLPRI|EPOLLERR|EPOLLHUP|
        EPOLLRDNORM|EPOLLRDBAND|EPOLLWRNORM|EPOLLWRBAND|EPOLLRDHUP|EPOLLONESHOT|EPOLLET;
    const auto events=static_cast<std::uint32_t>(unpackWord(std::span{wire}.first(4)));
    if (events&~supported) return error(EINVAL);
    const EpollEntry entry{target->file,r[2],events,unpackWord(std::span{wire}.last(8)),true};
    if (r[1]==EPOLL_CTL_ADD) {
        if (found!=interests.end()) return error(EEXIST);
        if (interests.size()>=kEpollLimit) return error(ENOSPC);
        interests.push_back(entry);
    } else {
        if (found==interests.end()) return error(ENOENT);
        *found=entry;
    }
    return 0;
}

std::uint32_t ArmEabi::epollEvents(const EpollEntry& interest,const Thread& thread) const {
    if (!interest.enabled) return 0;
    const auto target=interest.target.lock();
    if (!target) return 0;
    const auto ready=pollMask(*target,thread)&(interest.events|EPOLLERR|EPOLLHUP);
    if (!ready || !(interest.events&EPOLLET) || (ready&~interest.reported)) return ready;
    // Matching wakeups can enqueue an edge even if the file has stayed ready
    // since the previous wait. poll() on an epoll fd must not consume it.
    if ((interest.events&(EPOLLIN|EPOLLRDNORM)) && readSequence(*target,thread)>interest.read_sequence)
        return ready;
    if ((interest.events&(EPOLLOUT|EPOLLWRNORM)) && target->write_sequence!=interest.write_sequence)
        return ready;
    return 0;
}

std::optional<std::uint32_t> ArmEabi::epollReady(const PendingEpoll& request,bool expired,const Thread& thread) {
    auto& file=*request.file;
    std::erase_if(file.interests,[](const auto& entry) { return entry.target.expired(); });
    std::array<std::uint8_t,kEpollLimit*kEpollEventSize> wire{};
    struct Ready { std::size_t index; std::uint32_t events; };
    std::array<Ready,kEpollLimit> reported{};
    std::size_t count=0;
    for (std::size_t step=0;step<file.interests.size() && count<request.count;++step) {
        const auto index=(file.next_interest+step)%file.interests.size();
        const auto& entry=file.interests[index];
        const auto events=epollEvents(entry,thread);
        if (!events) continue;
        const auto serialized=packWords<8>(std::array<std::uint64_t,2>{events,entry.data});
        std::copy(serialized.begin(),serialized.end(),wire.begin()+count*kEpollEventSize);
        reported[count++]={index,events};
    }
    if (!count) {
        if (expired) return 0;
        return std::nullopt;
    }
    if (!memory_.write(request.address,std::span{wire}.first(count*kEpollEventSize))) return error(EFAULT);
    // Commit notifications only after the whole guest output buffer was written.
    for (const auto [index,events]:std::span{reported}.first(count)) {
        auto& entry=file.interests[index];
        if (entry.events&EPOLLET) {
            const auto target=entry.target.lock();
            entry.reported=events;
            entry.read_sequence=readSequence(*target,thread);
            entry.write_sequence=target->write_sequence;
        }
        if (entry.events&EPOLLONESHOT) entry.enabled=false;
    }
    file.next_interest=(reported[count-1].index+1)%file.interests.size();
    return static_cast<std::uint32_t>(count);
}

std::uint32_t ArmEabi::waitEpoll(const std::array<std::uint32_t,16>& r) {
    const auto* desc=descriptor(r[0]);
    if (!desc) return error(EBADF);
    if (desc->file->kind!=FileKind::Epoll || !r[2] || r[2]>INT32_MAX/kEpollEventSize) return error(EINVAL);
    if (std::uint64_t{r[1]}+std::uint64_t{r[2]}*kEpollEventSize>(std::uint64_t{1}<<32)) return error(EFAULT);
    std::optional<std::uint64_t> mask;
    if (r[7]!=252) {
        if (const auto failure=readPollMask(r[4],r[5],mask)) return error(failure);
    }
    const bool wide=r[7]==441;
    std::optional<Deadline> deadline;
    if (const auto failure=waitDeadline(r[3],!wide,wide,deadline)) return error(failure);
    PendingEpoll request{desc->file,r[1],r[2]};
    const bool expired=deadline && timeToDeadline(*deadline)==std::chrono::nanoseconds::zero();
    if (const auto result=epollReady(request,expired,currentThread())) return *result;
    return park(0,0,deadline,0,std::move(request),mask);
}

std::optional<std::uint32_t> ArmEabi::resumeIo(Thread& thread,bool expired) {
    auto& wait=*thread.wait;
    if (auto* pending=std::get_if<PendingTransfer>(&wait.operation)) {
        const auto try_again=retryTransfer(*pending,thread);
        if (try_again!=error(EAGAIN)) return try_again;
    } else if (const auto* pending=std::get_if<PendingCopy>(&wait.operation)) {
        return retryCopy(*pending,thread.tid);
    } else if (const auto* pending=std::get_if<PendingPoll>(&wait.operation)) {
        return pollReady(*pending,wait.deadline,expired,thread);
    } else if (const auto* pending=std::get_if<PendingEpoll>(&wait.operation)) {
        return epollReady(*pending,expired,thread);
    }
    return std::nullopt;
}

std::optional<std::chrono::nanoseconds> ArmEabi::timerDelay(const OpenFile& file,std::uint32_t events) const {
    if (file.udp) return std::chrono::milliseconds{2};
    if (!(events&(POLLIN|POLLRDNORM))) return std::nullopt;
    if (file.kind==FileKind::Timer && file.timer.next) return timeToDeadline(timerDeadline(file.timer));
    if (file.kind!=FileKind::Epoll) return std::nullopt;
    std::optional<std::chrono::nanoseconds> earliest;
    for (const auto& interest:file.interests) {
        if (!interest.enabled || !(interest.events&(EPOLLIN|EPOLLRDNORM))) continue;
        const auto target=interest.target.lock();
        if (target && target->udp) {
            const std::chrono::nanoseconds retry=std::chrono::milliseconds{2};
            earliest=earliest?std::min(*earliest,retry):retry;
            continue;
        }
        if (!target || target->kind!=FileKind::Timer || !target->timer.next) continue;
        if ((interest.events&EPOLLET) && interest.reported && interest.read_sequence==target->read_sequence)
            continue;
        const auto delay=timeToDeadline(timerDeadline(target->timer));
        earliest=earliest?std::min(*earliest,delay):delay;
    }
    return earliest;
}

std::optional<std::chrono::nanoseconds> ArmEabi::ioDelay(const PendingOperation& io) {
    if (const auto* transfer=std::get_if<PendingTransfer>(&io)) return timerDelay(*transfer->file,POLLIN);
    if (const auto* epoll=std::get_if<PendingEpoll>(&io)) return timerDelay(*epoll->file,POLLIN);
    std::optional<std::chrono::nanoseconds> earliest;
    if (const auto* poll=std::get_if<PendingPoll>(&io)) {
        for (const auto entry:poll->entries) {
            const auto* desc=descriptor(entry.fd);
            if (!desc) continue;
            if (const auto delay=timerDelay(*desc->file,entry.events))
                earliest=earliest?std::min(*earliest,*delay):*delay;
        }
    }
    return earliest;
}
}
