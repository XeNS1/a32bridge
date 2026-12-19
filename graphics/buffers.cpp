#include "internal.h"

namespace a32bridge::graphics {
BufferRef* Context::bufferBinding(GLenum target) {
    switch (target) {
    case GL_ARRAY_BUFFER:return &vbo;
    case GL_ELEMENT_ARRAY_BUFFER:return &vertex().ebo;
    case GL_PIXEL_PACK_BUFFER:return &pack_buffer;
    case GL_PIXEL_UNPACK_BUFFER:return &unpack_buffer;
    case GL_COPY_READ_BUFFER:return &copy_read;
    case GL_COPY_WRITE_BUFFER:return &copy_write;
    case GL_UNIFORM_BUFFER:return &uniform;
    case GL_TRANSFORM_FEEDBACK_BUFFER:return &feedback;
    default:return nullptr;
    }
}

namespace {
bool contains(const Buffer& buffer,Word offset,Word count) {
    return offset<=buffer.size && count<=buffer.size-offset;
}
void discardPages(GuestMemory& memory,Word address,Word bytes) {
    for (Word i=0;i<bytes;i+=kGuestPageSize) memory.unmapPage(address+i);
}
Word availableAddress(const GuestMemory& memory,Word bytes) {
    // Between the JNI copy area and the function return trap. Check actual
    // ranges as well, so a guest mapping cannot be displaced.
    constexpr Word end=0x60000000;
    if (bytes>memory.byteLimit()-memory.mappedBytes()) return 0;
    Word p=0x58000000;
    while (bytes<=end-p) {
        const auto range=memory.nextMapping(p,end);
        if (!range || bytes<=range->begin-p) return p;
        p=Word(range->end);
    }
    return 0;
}
void writeMapped(const Arguments& a,Buffer& buffer,Word offset,Word bytes,Report& stats) {
    const auto& m=buffer.mapping;
    if (!bytes) return;
    const auto p=Arguments::add(m.address,offset);
    a.readable(p,bytes);
    if (buffer.data.empty()) a.read(p,m.native+offset,bytes);
    else {
        auto* shadow=buffer.data.data()+m.offset+offset;
        a.read(p,shadow,bytes);
        std::memcpy(m.native+offset,shadow,bytes);
    }
    stats.uploaded_bytes+=bytes;
}
}

void Bridge::Impl::dropMapping(GuestMemory& mem,Buffer& buffer) {
    const auto p=buffer.mapping.address;
    if (!p) return;
    discardPages(mem,p,mapped_ranges.at(p).bytes);
    mapped_ranges.erase(p);
    buffer.mapping={};
}

void Bridge::Impl::reapMappings(GuestMemory& mem) {
    for (auto it=mapped_ranges.begin();it!=mapped_ranges.end();) {
        if (!it->second.owner.expired()) { ++it;continue; }
        discardPages(mem,it->first,it->second.bytes);
        it=mapped_ranges.erase(it);
    }
}

Word Bridge::Impl::glBuffers(Op op,Context& ctx,const Arguments& a) {
    if (op==Op::glDeleteBuffers) {
        require(a[0]<=65536,"object count");
        const auto values=a.array<GLuint>(a[1],a[0]);
        if (!ctx.checked([&]{glDeleteBuffers(a[0],values.data());})) return 0;
        for (const auto id:values) {
            auto it=ctx.shared->buffers.find(id);
            if (it==ctx.shared->buffers.end()) continue;
            auto& vertex=ctx.vertex();
            for (auto* ref:{&ctx.vbo,&vertex.ebo,&ctx.pack_buffer,&ctx.unpack_buffer,
                            &ctx.copy_read,&ctx.copy_write,&ctx.uniform,&ctx.feedback})
                if (*ref==it->second) ref->reset();
            for (auto& [index,v]:vertex.arrays) {
                if (v.buffer!=it->second) continue;
                v.buffer.reset();
                v.initialized=false;
            }
            dropMapping(a.memory,*it->second);
            ctx.shared->buffers.erase(it);
        }
        return 0;
    }

    const auto target=a[0];
    auto* bound=ctx.bufferBinding(target);
    if (!bound) return fail(ctx,GL_INVALID_ENUM);
    if (op==Op::glBindBuffer || op==Op::glBindBufferRange || op==Op::glBindBufferBase) {
        const bool indexed=op!=Op::glBindBuffer;
        const auto name=a[indexed?2:1];
        if (indexed && target!=GL_UNIFORM_BUFFER && target!=GL_TRANSFORM_FEEDBACK_BUFFER)
            return fail(ctx,GL_INVALID_ENUM);
        if (!ctx.checked([&]{
            if (!indexed) glBindBuffer(target,name);
            else if (op==Op::glBindBufferBase) glBindBufferBase(target,a[1],name);
            else glBindBufferRange(target,a[1],name,a.scalar<GLint>(3),a.scalar<GLint>(4));
        })) return 0;
        if (!name) { bound->reset();return 0; }
        auto& obj=ctx.shared->buffers[name];
        if (!obj) obj=std::make_shared<Buffer>(name,retained_bytes);
        *bound=obj;
        if (indexed && target==GL_TRANSFORM_FEEDBACK_BUFFER) {
            // This object may be written from a non-current transform feedback
            // object later. Avoid a shadow until the object is destroyed.
            obj->feedback=true;
            obj->invalidate();
        }
        return 0;
    }

    if (!*bound) return fail(ctx,GL_INVALID_OPERATION);
    auto& buffer=**bound;
    auto& m=buffer.mapping;
    switch (op) {
    case Op::glBufferData:case Op::glBufferSubData: {
        const bool sub=op==Op::glBufferSubData;
        const auto offset=sub?a[1]:0,size=a[sub?2:1],address=a[sub?3:2];
        if (size>transferLimit || offset>transferLimit-size) return fail(ctx,GL_INVALID_VALUE);
        if (sub && !contains(buffer,offset,size)) return fail(ctx,GL_INVALID_VALUE);
        if (sub && m.native) return fail(ctx,GL_INVALID_OPERATION);
        auto data=a.array<GLubyte>(address,address || sub?size:0);
        if (sub) {
            if (!ctx.checked([&]{glBufferSubData(target,offset,size,data.data());})) break;
            if (!buffer.data.empty()) std::copy(data.begin(),data.end(),buffer.data.begin()+offset);
        } else {
            const auto other=retained_bytes-buffer.data.size();
            const bool mirror=!buffer.feedback && size<=transferLimit-other &&
                (target==GL_ARRAY_BUFFER || target==GL_ELEMENT_ARRAY_BUFFER);
            if (mirror && !address) data.resize(size);
            if (!ctx.checked([&]{glBufferData(target,size,data.empty()?nullptr:data.data(),a[3]);})) break;
            dropMapping(a.memory,buffer);
            buffer.size=size;
            buffer.data=mirror?std::move(data):std::vector<GLubyte>{};
            retained_bytes=other+buffer.data.size();
        }
        if (address) stats.uploaded_bytes+=size;
        break;
    }
    case Op::glCopyBufferSubData: {
        auto* write=ctx.bufferBinding(a[1]);
        if (!write) return fail(ctx,GL_INVALID_ENUM);
        if (!*write || m.native || (*write)->mapping.native) return fail(ctx,GL_INVALID_OPERATION);
        auto& dest=**write;
        const auto srcOffset=a[2],destOffset=a[3],bytes=a[4];
        if (!contains(buffer,srcOffset,bytes) || !contains(dest,destOffset,bytes))
            return fail(ctx,GL_INVALID_VALUE);
        if (!ctx.checked([&]{glCopyBufferSubData(target,a[1],srcOffset,destOffset,bytes);})) break;
        if (bytes && !dest.data.empty()) {
            if (buffer.data.empty()) dest.invalidate();
            else std::memmove(dest.data.data()+destOffset,buffer.data.data()+srcOffset,bytes);
        }
        break;
    }
    case Op::glGetBufferPointerv: {
        a.writable(a[2],4);
        void* pointer=nullptr;
        if (ctx.checked([&]{glGetBufferPointerv(target,a[1],&pointer);})) {
            require(pointer==m.native,"buffer mapping mismatch");
            a.store(a[2],pointer?m.address:0u);
        }
        break;
    }
    case Op::glMapBufferRange: {
        const auto offset=a[1],length=a[2],access=a[3];
        constexpr auto invalidate=GL_MAP_INVALIDATE_BUFFER_BIT|GL_MAP_INVALIDATE_RANGE_BIT;
        constexpr auto allowed=invalidate|GL_MAP_UNSYNCHRONIZED_BIT|GL_MAP_READ_BIT|GL_MAP_WRITE_BIT|GL_MAP_FLUSH_EXPLICIT_BIT;
        if (!contains(buffer,offset,length) || (access&~allowed)) return fail(ctx,GL_INVALID_VALUE);
        const bool read=access&GL_MAP_READ_BIT,write=access&GL_MAP_WRITE_BIT;
        if (m.native || !length || (!read && !write) || (!write && (access&GL_MAP_FLUSH_EXPLICIT_BIT))
                || (read && (access&(invalidate|GL_MAP_UNSYNCHRONIZED_BIT))))
            return fail(ctx,GL_INVALID_OPERATION);
        reapMappings(a.memory);
        const auto bytes=(length+kGuestPageSize-1)&~(kGuestPageSize-1);
        const auto address=availableAddress(a.memory,bytes);
        if (!address) return fail(ctx,GL_OUT_OF_MEMORY);
        a.memory.map(address,bytes,write?Read|Write:Read);
        mapped_ranges.emplace(address,MappedRange{*bound,bytes});
        m={address,offset,length,access,nullptr};
        // Never read through a write-only driver mapping. Preserve bytes the
        // guest leaves untouched unless it explicitly discards this storage.
        if (!read && !(access&invalidate)) {
            if (!buffer.data.empty()) a.memory.initialize(address,{buffer.data.data()+offset,length});
            else {
                auto* old=static_cast<const GLubyte*>(glMapBufferRange(target,offset,length,GL_MAP_READ_BIT));
                if (!old) { dropMapping(a.memory,buffer);return 0; }
                a.memory.initialize(address,{old,length});
                if (!glUnmapBuffer(target)) { dropMapping(a.memory,buffer);return fail(ctx,GL_OUT_OF_MEMORY); }
            }
        }
        m.native=static_cast<GLubyte*>(glMapBufferRange(target,offset,length,access));
        if (!m.native) { dropMapping(a.memory,buffer);return 0; }
        if (read) {
            a.memory.initialize(address,{m.native,length});
            stats.readback_bytes+=length;
        }
        if (access&invalidate) buffer.invalidate();
        return address;
    }
    case Op::glFlushMappedBufferRange: {
        const auto offset=a[1],length=a[2];
        if (!m.native || !(m.access&GL_MAP_FLUSH_EXPLICIT_BIT)) return fail(ctx,GL_INVALID_OPERATION);
        if (offset>m.length || length>m.length-offset) return fail(ctx,GL_INVALID_VALUE);
        writeMapped(a,buffer,offset,length,stats);
        glFlushMappedBufferRange(target,offset,length);
        break;
    }
    case Op::glUnmapBuffer: {
        if (!m.native) return fail(ctx,GL_INVALID_OPERATION);
        if ((m.access&GL_MAP_WRITE_BIT) && !(m.access&GL_MAP_FLUSH_EXPLICIT_BIT))
            writeMapped(a,buffer,0,m.length,stats);
        const auto ok=glUnmapBuffer(target);
        dropMapping(a.memory,buffer);
        if (!ok) buffer.invalidate();
        return ok;
    }
    default:throw std::invalid_argument("unexpected buffer operation");
    }
    return 0;
}
}
