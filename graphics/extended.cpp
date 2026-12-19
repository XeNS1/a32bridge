#include "internal.h"

namespace a32bridge::graphics {
namespace {
template<class T> void clearValues(const Arguments& a,void(*fn)(GLenum,GLint,const T*)) {
    T data[4]{};
    a.read(a[2],data,a[0]==GL_COLOR?4:1);
    fn(a[0],a[1],data);
}

template<class T> void integerVector(const Arguments& a,void(*fn)(GLuint,const T*)) {
    T value[4];
    a.read(a[1],value,4);
    fn(a[0],value);
}

void blockInfo(Context& ctx,const Arguments& a) {
    GLint count=1;
    if (a[2]==GL_UNIFORM_BLOCK_ACTIVE_UNIFORM_INDICES) {
        if (!ctx.checked([&]{glGetActiveUniformBlockiv(a[0],a[1],GL_UNIFORM_BLOCK_ACTIVE_UNIFORMS,&count);})) return;
        require(count>=0 && count<=65536,"active uniform count");
    }
    a.writable(a[3],count*4);
    std::vector<GLint> values(count);
    if (ctx.checked([&]{glGetActiveUniformBlockiv(a[0],a[1],a[2],values.data());}))
        a.write(a[3],values.data(),values.size());
}

void getBinary(Context& ctx,const Arguments& a) {
    const auto capacity=a[1],length=a[2],format=a[3],data=a[4];
    if (length) a.writable(length,4);
    a.writable(format,4);
    a.writable(data,capacity);
    GLenum type=0;
    GLsizei n=0;
    std::vector<GLubyte> bytes(capacity);
    if (!ctx.checked([&]{glGetProgramBinary(a[0],capacity,&n,&type,bytes.data());})) return;
    require(n>=0 && Word(n)<=capacity,"program binary length");
    if (length) a.store(length,n);
    a.store(format,type);
    a.write(data,bytes.data(),n);
}

void internalFormat(Context& ctx,const Arguments& a) {
    const auto capacity=a[3],pointer=a[4];
    if (!capacity) {
        glGetInternalformativ(a[0],a[1],a[2],0,nullptr);
        return;
    }
    GLint count=1;
    if (a[2]==GL_SAMPLES && !ctx.checked([&]{
        glGetInternalformativ(a[0],a[1],GL_NUM_SAMPLE_COUNTS,1,&count);
    })) return;
    require(count>=0 && count<=4096,"internal format samples");
    const auto n=std::min(capacity,Word(count));
    a.writable(pointer,n*4);
    std::vector<GLint> values(n);
    if (ctx.checked([&]{glGetInternalformativ(a[0],a[1],a[2],n,values.data());}))
        a.write(pointer,values.data(),n);
}
}

Word Bridge::Impl::glSync(Op op,Context& ctx,const Arguments& a) {
    auto& fences=ctx.shared->fences;
    if (op==Op::glFenceSync) {
        if (next_fence>=0x68000000 || fences.size()>=65536) return fail(ctx,GL_OUT_OF_MEMORY);
        const auto native=glFenceSync(a[0],a[1]);
        if (!native) return 0;
        const auto token=next_fence++;
        fences.emplace(token,native);
        return token;
    }
    const auto it=fences.find(a[0]);
    if (op==Op::glIsSync) return it!=fences.end() && glIsSync(it->second);
    if (op==Op::glDeleteSync && !a[0]) return 0;
    if (it==fences.end()) {
        ctx.remember(GL_INVALID_VALUE);
        return op==Op::glClientWaitSync?GL_WAIT_FAILED:0;
    }
    const auto native=it->second;
    switch (op) {
    case Op::glDeleteSync:
        if (ctx.checked([&]{glDeleteSync(native);})) fences.erase(it);
        break;
    case Op::glClientWaitSync:return glClientWaitSync(native,a[1],a.doubleWord(2));
    case Op::glWaitSync:glWaitSync(native,a[1],a.doubleWord(2));break;
    case Op::glGetSynciv: {
        if (a[2]>INT32_MAX) return fail(ctx,GL_INVALID_VALUE);
        const auto capacity=std::min(a[2],1u),length=a[3],address=a[4];
        if (length) a.writable(length,4);
        a.writable(address,capacity*4);
        GLint value=0;
        GLsizei written=0;
        if (!ctx.checked([&]{glGetSynciv(native,a[1],capacity,&written,&value);})) break;
        require(written>=0 && Word(written)<=capacity,"sync query length");
        if (length) a.store(length,written);
        if (written) a.store(address,value);
        break;
    }
    default:throw std::invalid_argument("unexpected sync operation");
    }
    return 0;
}

Word Bridge::Impl::glExtended(Op op,Context& ctx,const Arguments& a) {
    switch (op) {
    case Op::glFenceSync:case Op::glIsSync:case Op::glDeleteSync:
    case Op::glWaitSync:case Op::glClientWaitSync:case Op::glGetSynciv:return glSync(op,ctx,a);
    case Op::glBindTransformFeedback:return a.invoke(glBindTransformFeedback);
    case Op::glDrawBuffers:
        if (a[0]>INT32_MAX) return fail(ctx,GL_INVALID_VALUE);
        glDrawBuffers(a[0],a.array<GLenum>(a[1],a[0]).data());
        break;
    case Op::glInvalidateFramebuffer:case Op::glInvalidateSubFramebuffer:case Op::glDiscardFramebufferEXT: {
        if (a[1]>INT32_MAX) return fail(ctx,GL_INVALID_VALUE);
        const auto items=a.array<GLenum>(a[2],a[1]);
        if (op==Op::glInvalidateSubFramebuffer)
            glInvalidateSubFramebuffer(a[0],a[1],items.data(),a[3],a[4],a[5],a[6]);
        else glInvalidateFramebuffer(a[0],a[1],items.data());
        break;
    }
    case Op::glVertexAttribI4iv:integerVector(a,glVertexAttribI4iv);break;
    case Op::glVertexAttribI4uiv:integerVector(a,glVertexAttribI4uiv);break;
    case Op::glClearBufferiv:clearValues(a,glClearBufferiv);break;
    case Op::glClearBufferuiv:clearValues(a,glClearBufferuiv);break;
    case Op::glClearBufferfv:clearValues(a,glClearBufferfv);break;
    case Op::glGetInternalformativ:
        if (a[3]>INT32_MAX) return fail(ctx,GL_INVALID_VALUE);
        internalFormat(ctx,a);
        break;
    case Op::glTransformFeedbackVaryings:
    case Op::glGetUniformIndices: {
        if (a[1]>INT32_MAX) return fail(ctx,GL_INVALID_VALUE);
        require(a[1]<=65536,"shader variable count");
        const auto addresses=a.array<Word>(a[2],a[1]);
        std::vector<std::string> names(a[1]);
        std::vector<const GLchar*> pointers(a[1]);
        std::size_t remaining=4*1024*1024;
        for (std::size_t i=0;i<addresses.size();++i) {
            names[i]=a.string(addresses[i],std::min<std::size_t>(remaining,4096));
            remaining-=names[i].size()+1;
            pointers[i]=names[i].c_str();
        }
        if (op==Op::glTransformFeedbackVaryings) {
            glTransformFeedbackVaryings(a[0],a[1],pointers.data(),a[3]);
            break;
        }
        a.writable(a[3],a[1]*4);
        std::vector<GLuint> indices(a[1]);
        if (ctx.checked([&]{glGetUniformIndices(a[0],a[1],pointers.data(),indices.data());}))
            a.write(a[3],indices.data(),indices.size());
        break;
    }
    case Op::glGetActiveUniformsiv: {
        if (a[1]>INT32_MAX) return fail(ctx,GL_INVALID_VALUE);
        const auto indices=a.array<GLuint>(a[2],a[1]);
        a.writable(a[4],a[1]*4);
        std::vector<GLint> values(a[1]);
        if (ctx.checked([&]{glGetActiveUniformsiv(a[0],a[1],indices.data(),a[3],values.data());}))
            a.write(a[4],values.data(),values.size());
        break;
    }
    case Op::glGetActiveUniformBlockiv:blockInfo(ctx,a);break;
    case Op::glGetActiveUniformBlockName: {
        if (a[2]>INT32_MAX) return fail(ctx,GL_INVALID_VALUE);
        const auto capacity=a[2],length=a[3],output=a[4];
        if (length) a.writable(length,4);
        a.writable(output,capacity);
        std::vector<GLchar> name(capacity);
        GLsizei n=0;
        if (!ctx.checked([&]{glGetActiveUniformBlockName(a[0],a[1],capacity,&n,name.data());})) break;
        require(n>=0 && (!n || Word(n)<capacity),"uniform block name length");
        if (length) a.store(length,n);
        if (capacity) a.write(output,name.data(),n+1);
        break;
    }
    case Op::glGetProgramBinary:case Op::glGetProgramBinaryOES:
        if (a[1]>INT32_MAX) return fail(ctx,GL_INVALID_VALUE);
        getBinary(ctx,a);
        break;
    case Op::glProgramBinary:case Op::glProgramBinaryOES: {
        if (a[3]>INT32_MAX) return fail(ctx,GL_INVALID_VALUE);
        const auto data=a.array<GLubyte>(a[2],a[3]);
        glProgramBinary(a[0],a[1],data.data(),a[3]);
        stats.uploaded_bytes+=data.size();
        break;
    }
    default:throw std::invalid_argument("GLES operation unavailable");
    }
    return 0;
}
}
