#include "arm_eabi.h"
#include "arm_wire.h"

#include <algorithm>
#include <cerrno>
#include <fcntl.h>

namespace a32bridge {
std::optional<std::uint64_t> ArmEabi::readFileOffset(std::uint32_t address,bool wide) const {
    std::array<std::uint8_t,8> raw{};
    if (!memory_.read(address,std::span{raw}.first(wide?8:4))) return std::nullopt;
    const auto value=arm_wire::unpackWord(raw);
    if (!wide && (value&0x80000000u)) return value|0xffffffff00000000ULL;
    return value;
}

bool ArmEabi::writeFileOffset(std::uint32_t address,bool wide,std::uint64_t offset) {
    const auto raw=arm_wire::packWords<8>(std::array{offset});
    return memory_.write(address,std::span{raw}.first(wide?8:4));
}

std::span<const std::uint8_t> ArmEabi::OpenFile::readView(std::uint64_t start,std::uint32_t count) const {
    if (memory_file) return memory_file->readView(start,count);
    if (start>=data.size()) return {};
    return data.subspan(start,std::min<std::uint64_t>({count,data.size()-start,kGuestPageSize-start%kGuestPageSize}));
}

int ArmEabi::copyFileBytes(const OpenFile& source,std::uint64_t from,OpenFile& target,
                           std::uint64_t to,std::uint32_t bytes) {
    if (target.kind==FileKind::Zero || target.kind==FileKind::Null) return static_cast<int>(bytes);
    if (target.kind==FileKind::Output || target.kind==FileKind::Error) {
        auto& text=target.kind==FileKind::Output?stdout_text:stderr_text;
        if (bytes>kOutputLimit-text.size()) return -EFBIG;
        text.reserve(text.size()+bytes);
        std::uint32_t done=0;
        while (done<bytes) {
            const auto input=source.readView(from+done,bytes-done);
            if (input.empty()) break;
            text.append(reinterpret_cast<const char*>(input.data()),input.size());
            done+=input.size();
        }
        return static_cast<int>(done);
    }
    if (!target.memory_file) return -EINVAL;
    if (const auto failure=target.memory_file->checkWrite(to,bytes)) return -failure;
    std::uint32_t done=0;
    while (done<bytes) {
        const auto input=source.readView(from+done,bytes-done);
        if (input.empty()) break;
        const auto copied=target.memory_file->writeView(to+done,input);
        if (copied<=0) return done?static_cast<int>(done):copied;
        done+=copied;
    }
    return static_cast<int>(done);
}

std::uint32_t ArmEabi::copyFileRange(const std::array<std::uint32_t,16>& r) {
    const auto* input=descriptor(r[0]);
    const auto* output=descriptor(r[2]);
    if (!input || !output) return error(EBADF);
    auto& src=*input->file;
    auto& dst=*output->file;
    const auto from=r[1]?readFileOffset(r[1],true):std::optional{src.offset};
    const auto to=r[3]?readFileOffset(r[3],true):std::optional{dst.offset};
    if (!from || !to) return error(EFAULT);
    if (r[5]) return error(EINVAL);
    if (src.kind==FileKind::Directory || dst.kind==FileKind::Directory) return error(EISDIR);
    const auto regular=[](const OpenFile& file) {
        return file.memory_file || file.kind==FileKind::Regular || file.kind==FileKind::ProcText;
    };
    if (!regular(src) || !regular(dst)) return error(EINVAL);
    if ((src.flags&kPathOnly) || (src.flags&kAccessMode)==kWriteOnly ||
        (dst.flags&(kPathOnly|kAppend)) || !(dst.flags&kAccessMode)) return error(EBADF);
    // The read-only image and guest tmpfs are different filesystems.
    if (!src.memory_file || !dst.memory_file) return error(EXDEV);
    if (*from>UINT64_MAX-r[4] || *to>UINT64_MAX-r[4]) return error(EOVERFLOW);
    if (*from>INT64_MAX || *to>INT64_MAX) return error(EINVAL);
    if (*to==INT64_MAX) return error(EFBIG);
    if (*from>=src.length()) return 0;
    const auto count=std::min<std::uint64_t>({r[4],src.length()-*from,INT64_MAX-*to});
    if (!count) return 0;
    if (src.memory_file==dst.memory_file && *from+count>*to && *to+count>*from) return error(EINVAL);
    const auto result=copyFileBytes(src,*from,dst,*to,std::min<std::uint64_t>(kTransferLimit,count));
    if (result<=0) return static_cast<std::uint32_t>(result);
    // The transfer is committed before Linux copies either offset back.
    // Both updates are attempted even if one pointer has become read-only.
    bool fault=false;
    if (r[1]) fault=!writeFileOffset(r[1],true,*from+result);
    else src.offset=*from+result;
    if (r[3]) fault|=!writeFileOffset(r[3],true,*to+result);
    else dst.offset=*to+result;
    return fault?error(EFAULT):static_cast<std::uint32_t>(result);
}

std::uint32_t ArmEabi::sendToPipe(const PendingCopy& pending,std::uint32_t tid) {
    auto& pipe=*pending.output->pipe;
    // splice_file_to_pipe checks the reader and room before looking at EOF.
    if (pipe.reader.expired()) {
        signalBrokenPipe(tid);
        return error(EPIPE);
    }
    if (pipe.full()) return error(EAGAIN);
    std::uint32_t done=0;
    while (!pipe.full() && done<pending.count) {
        auto& slot=pipe.at(pipe.used);
        const auto start=pending.position+done;
        const auto remaining=pending.count-done;
        std::span<const std::uint8_t> view;
        if (auto& file=pending.input->memory_file) {
            view=file->readView(start,remaining,&slot.borrowed,pipe_holes_);
        } else {
            view=pending.input->readView(start,remaining);
            if (!view.empty()) slot.borrowed=std::shared_ptr<const std::uint8_t>(pending.input,view.data());
        }
        if (view.empty()) break;
        slot.begin=0;
        slot.end=view.size();
        ++pipe.used;
        pipe.size+=view.size();
        done+=view.size();
    }
    if (done) {
        if (const auto reader=pipe.reader.lock()) ++reader->read_sequence;
    }
    return done;
}

std::uint32_t ArmEabi::pipeToPipe(const PendingCopy& request,std::uint32_t tid) {
    auto& src=*request.input->pipe;
    auto& dst=*request.output->pipe;
    if (!src.used && !src.writer.expired()) return error(EAGAIN);
    if (dst.reader.expired()) {
        signalBrokenPipe(tid);
        return error(EPIPE);
    }
    if (dst.full()) return error(EAGAIN);
    const bool duplicate=request.kind==PendingCopy::Kind::Tee;
    const auto before=src.used;
    std::size_t index=0;
    std::uint32_t done=0;
    while (index<src.used && !dst.full() && done<request.count) {
        auto& in=src.at(index);
        auto& out=dst.at(dst.used);
        const auto remaining=in.end-in.begin;
        const auto count=std::min(remaining,request.count-done);
        if (!duplicate && count==remaining) {
            // Transferring a whole slot preserves its merge policy. A
            // duplicate or split must never absorb an unrelated write.
            out=std::move(in);
        } else {
            out.borrowed=in.pin();
            out.begin=0;
            out.end=count;
        }
        if (duplicate) ++index;
        else src.consume(count);
        ++dst.used;
        dst.size+=count;
        done+=count;
    }
    if (src.used<before) {
        if (auto writer=src.writer.lock()) ++writer->write_sequence;
    }
    if (done) {
        if (auto reader=dst.reader.lock()) ++reader->read_sequence;
    }
    return done;
}

std::uint32_t ArmEabi::pipeToFile(const PendingCopy& request) {
    auto& src=*request.input->pipe;
    auto& dst=*request.output;
    if (!src.used) return src.writer.expired()?0:error(EAGAIN);
    const auto count=std::min<std::size_t>(request.count,src.size);
    std::string* text=nullptr;
    if (dst.memory_file) {
        if (auto failure=dst.memory_file->checkWrite(request.position,count)) return error(failure);
    } else if (dst.kind==FileKind::Output || dst.kind==FileKind::Error) {
        text=dst.kind==FileKind::Output?&stdout_text:&stderr_text;
        if (count>kOutputLimit-text->size()) return error(EFBIG);
        text->reserve(text->size()+count);
    } else if (dst.kind!=FileKind::Null) return error(EINVAL);
    const auto before=src.used;
    std::uint32_t done=0;
    while (done<count) {
        const auto& page=src.at(0);
        const auto size=std::min<std::size_t>(count-done,page.end-page.begin);
        auto copied=static_cast<int>(size);
        if (dst.memory_file) {
            copied=dst.memory_file->writeView(request.position+done,{page.bytes(),size});
            if (copied<=0) {
                if (!done) return static_cast<std::uint32_t>(copied);
                break;
            }
        } else if (text) text->append(reinterpret_cast<const char*>(page.bytes()),size);
        src.consume(copied);
        done+=copied;
    }
    if (src.used<before) {
        if (auto writer=src.writer.lock()) ++writer->write_sequence;
    }
    return done;
}

std::optional<std::uint32_t> ArmEabi::retryCopy(const PendingCopy& request,std::uint32_t tid) {
    auto& input=*request.input;
    auto& output=*request.output;
    const auto from=request.position;
    std::uint32_t result;
    if (input.pipe) {
        result=output.pipe?pipeToPipe(request,tid):pipeToFile(request);
    } else if (output.kind==FileKind::PipeWrite) {
        result=sendToPipe(request,tid);
    } else {
        const auto bytes=from<input.length()?std::min<std::uint64_t>(request.count,input.length()-from):0;
        result=copyFileBytes(input,from,output,output.offset,bytes);
        if (result<=kTransferLimit && output.memory_file) output.offset+=result;
    }
    if (result==error(EAGAIN) && !request.nonblocking) return std::nullopt;
    if (!request.sendfile() && result>kTransferLimit) return result;
    const auto pos=from+(result<=kTransferLimit?result:0);
    if (request.offset_address) {
        if (!writeFileOffset(request.offset_address,request.wide(),pos)) return error(EFAULT);
    } else if (result && result<=kTransferLimit) {
        if (!input.pipe) input.offset=pos;
        else if (output.memory_file) output.offset=pos;
    }
    return result;
}

std::uint32_t ArmEabi::sendFile(const std::array<std::uint32_t,16>& r) {
    const bool wide=r[7]==239;
    const auto offset=r[2]?readFileOffset(r[2],wide):std::optional<std::uint64_t>{0};
    if (!offset) return error(EFAULT);
    // Both ARM entry points write back an explicit position even on failure.
    const auto fail=[&](int code) {
        if (r[2] && !writeFileOffset(r[2],wide,*offset)) return error(EFAULT);
        return error(code);
    };
    const auto* input=descriptor(r[1]);
    if (!input || (input->file->flags&kPathOnly) || (input->file->flags&kAccessMode)==kWriteOnly)
        return fail(EBADF);
    const auto& src=*input->file;
    if (r[2] && (src.pipe || src.hasRecords() || src.kind==FileKind::Input)) return fail(ESPIPE);
    const auto position=r[2]?*offset:src.offset;
    if (position>INT64_MAX) return fail(EINVAL);
    const auto* output=descriptor(r[0]);
    if (!output || (output->file->flags&kPathOnly) || !(output->file->flags&kAccessMode))
        return fail(EBADF);
    const auto& dst=*output->file;
    const auto maximum=!wide && r[2]?std::uint64_t{INT32_MAX}:std::uint64_t{INT64_MAX};
    auto count=std::min(r[3],kTransferLimit);
    if (position+count>maximum) {
        if (position>=maximum) return fail(EOVERFLOW);
        count=static_cast<std::uint32_t>(maximum-position);
    }
    if ((!src.memory_file && src.kind!=FileKind::Regular) || (dst.flags&kAppend)) return fail(EINVAL);
    PendingCopy pending{input->file,output->file,position,r[0],r[2],count,
                        wide?PendingCopy::Kind::Send64:PendingCopy::Kind::Send,(dst.flags&O_NONBLOCK)!=0};
    if (auto result=retryCopy(pending,threadId())) return *result;
    return park(0,0,std::nullopt,0,std::move(pending));
}

std::uint32_t ArmEabi::spliceFiles(const std::array<std::uint32_t,16>& r) {
    const bool tee=r[7]==342;
    const auto count=tee?r[2]:r[4],flags=tee?r[3]:r[5];
    if (!tee && !count) return 0;
    if (flags&~(SPLICE_F_NONBLOCK|SPLICE_F_MOVE|SPLICE_F_MORE|SPLICE_F_GIFT)) return error(EINVAL);
    if (!count) return 0;
    const auto* input=descriptor(r[0]);
    const auto* output=descriptor(tee?r[1]:r[2]);
    if (!input || !output) return error(EBADF);
    const auto& src=*input->file;
    const auto& dst=*output->file;
    const auto from=tee?0:r[1],to=tee?0:r[3];
    if ((src.pipe && from) || (dst.pipe && to)) return error(ESPIPE);
    const auto write_pos=to?readFileOffset(to,true):std::optional{dst.offset};
    const auto read_pos=from?readFileOffset(from,true):std::optional{src.offset};
    if (!write_pos || !read_pos) return error(EFAULT);
    if ((src.flags&kPathOnly) || (src.flags&kAccessMode)==kWriteOnly ||
        (dst.flags&kPathOnly) || !(dst.flags&kAccessMode)) return error(EBADF);
    if (src.pipe==dst.pipe || (tee && (!src.pipe || !dst.pipe))) return error(EINVAL);
    if (!src.pipe && !src.memory_file && src.kind!=FileKind::Regular) return error(EINVAL);
    if (!dst.pipe && (dst.flags&kAppend)) return error(EINVAL);
    if (to && !dst.memory_file && dst.kind!=FileKind::Null) return error(EINVAL);
    const auto position=src.pipe?*write_pos:*read_pos;
    if (position>INT64_MAX) return error(EINVAL);
    const bool nonblocking=(flags&SPLICE_F_NONBLOCK) || (src.pipe && (src.flags&O_NONBLOCK)) ||
                           (dst.pipe && (dst.flags&O_NONBLOCK));
    PendingCopy pending{input->file,output->file,position,r[0],src.pipe?to:from,std::min(count,kTransferLimit),
                        tee?PendingCopy::Kind::Tee:PendingCopy::Kind::Splice,nonblocking};
    if (auto result=retryCopy(pending,threadId())) return *result;
    return park(0,0,std::nullopt,0,std::move(pending));
}
}
