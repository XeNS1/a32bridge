#include "internal.h"
#include <dlfcn.h>

namespace a32bridge::graphics {
namespace {
constexpr GLuint legacyVertex=0x8074,legacyTexcoord=0x8078;
unsigned columns(GLenum type) {
    switch (type) {
    case GL_FLOAT_MAT2:case GL_FLOAT_MAT2x3:case GL_FLOAT_MAT2x4:return 2;
    case GL_FLOAT_MAT3:case GL_FLOAT_MAT3x2:case GL_FLOAT_MAT3x4:return 3;
    case GL_FLOAT_MAT4:case GL_FLOAT_MAT4x2:case GL_FLOAT_MAT4x3:return 4;
    default:return 1;
    }
}
// Some engines enable the union of multiple layouts before specifying
// pointers. Inspect the executable only for draws with missing inputs.
// Unknown state must never turn an unbound active array into a native read.
const std::vector<GLboolean>* programInputs(Context& ctx) {
    if (ctx.api<2 || ctx.max_attribs<=0) return nullptr;
    GLint program=0;
    glGetIntegerv(GL_CURRENT_PROGRAM,&program);
    if (!program) return nullptr;
    auto& cache=ctx.shared->programInputs;
    if (auto it=cache.find(program);it!=cache.end()) return &it->second;
    GLint linked=0,count=0,length=0;
    glGetProgramiv(program,GL_LINK_STATUS,&linked);
    if (!linked) return nullptr;
    glGetProgramiv(program,GL_ACTIVE_ATTRIBUTES,&count);
    glGetProgramiv(program,GL_ACTIVE_ATTRIBUTE_MAX_LENGTH,&length);
    if (count<0 || count>ctx.max_attribs || (count && (length<=0 || length>65536))) return nullptr;
    std::vector<GLboolean> active(ctx.max_attribs,GL_FALSE);
    std::vector<GLchar> name(count?length:0);
    for (GLint i=0;i<count;++i) {
        GLsizei used=0;
        GLint size=0;
        GLenum type=0;
        glGetActiveAttrib(program,i,length,&used,&size,&type,name.data());
        if (used<=0 || used>=length || size<=0) return nullptr;
        const auto loc=glGetAttribLocation(program,name.data());
        if (loc<0 && std::string_view(name.data(),used).starts_with("gl_")) continue;
        const auto width=std::uint64_t(size)*columns(type);
        if (loc<0 || loc>=ctx.max_attribs || width>std::uint64_t(ctx.max_attribs-loc)) return nullptr;
        std::fill_n(active.begin()+loc,width,GL_TRUE);
    }
    return &cache.emplace(program,std::move(active)).first->second;
}
template<class F> F fixedFunction(const char* name) {
    // Some EGL implementations expose only extensions from GetProcAddress.
    static void* const lib=dlopen("libGLESv1_CM.so",RTLD_NOW|RTLD_LOCAL);
    auto fn=lib?reinterpret_cast<F>(dlsym(lib,name)):nullptr;
    if (!fn) fn=reinterpret_cast<F>(eglGetProcAddress(name));
    require(fn!=nullptr,"GLES 1.x function unavailable");
    return fn;
}
void names(Context& ctx,const Arguments& a,void(*fn)(GLsizei,GLuint*)) {
    require(a[0]<=65536,"object count");
    a.writable(a[1],a[0]*4);
    std::vector<GLuint> values(a[0]);
    if (ctx.checked([&]{ fn(a[0],values.data()); })) a.write(a[1],values.data(),values.size());
}
void removeNames(const Arguments& a,void(*fn)(GLsizei,const GLuint*)) {
    require(a[0]<=65536,"object count");
    auto values=a.array<GLuint>(a[1],a[0]);
    fn(a[0],values.data());
}
template<int N> void vertexValue(const Arguments& a,void(*fn)(GLuint,const GLfloat*)) {
    GLfloat v[N];
    a.read(a[1],v,N);
    fn(a[0],v);
}
unsigned bytesPerComponent(GLenum type) {
    switch (type) {
    case GL_UNSIGNED_BYTE:case GL_BYTE:return 1;
    case GL_SHORT:case GL_UNSIGNED_SHORT:case GL_HALF_FLOAT:case 0x8d61:return 2;
    case GL_INT:case GL_UNSIGNED_INT:case GL_FIXED:case GL_FLOAT:
    case GL_INT_2_10_10_10_REV:case GL_UNSIGNED_INT_2_10_10_10_REV:return 4;
    default:return 0;
    }
}
unsigned attributeBytes(const ArrayView& v) {
    if (v.type==GL_INT_2_10_10_10_REV || v.type==GL_UNSIGNED_INT_2_10_10_10_REV) return 4;
    return v.size*bytesPerComponent(v.type);
}
// An integer offset is meaningful only with a nonzero GL buffer binding.
// Client memory always comes from a host-owned snapshot made at draw time.
const void* offsetPointer(Word offset) {
    return reinterpret_cast<const void*>(static_cast<std::uintptr_t>(offset));
}
void bindView(GLuint index,const ArrayView& v) {
    const auto* data=v.buffer?offsetPointer(v.address):v.data.data();
    if (index==legacyVertex || index==legacyTexcoord) {
        using Pointer=void(*)(GLint,GLenum,GLsizei,const void*);
        fixedFunction<Pointer>(index==legacyVertex?"glVertexPointer":"glTexCoordPointer")(v.size,v.type,v.stride,data);
    } else if (v.integer) glVertexAttribIPointer(index,v.size,v.type,v.stride,data);
    else glVertexAttribPointer(index,v.size,v.type,v.normalized,v.stride,data);
}
}

Word Bridge::Impl::glArrays(Op op,Context& ctx,const Arguments& a) {
    switch (op) {
    case Op::glGenTransformFeedbacks:case Op::glDeleteTransformFeedbacks:
    case Op::glGenVertexArrays:case Op::glDeleteVertexArrays:
    case Op::glGenVertexArraysOES:case Op::glDeleteVertexArraysOES:
    case Op::glGenSamplers:case Op::glDeleteSamplers:case Op::glGenQueries:case Op::glDeleteQueries:
    case Op::glGenBuffers:case Op::glGenTextures:case Op::glGenFramebuffers:case Op::glGenRenderbuffers:
    case Op::glDeleteBuffers:case Op::glDeleteTextures:case Op::glDeleteRenderbuffers:case Op::glDeleteFramebuffers:
        if (a.scalar<GLsizei>(0)<0) return fail(ctx,GL_INVALID_VALUE);
        break;
    default:break;
    }
    switch (op) {
    case Op::glGenVertexArrays:case Op::glGenVertexArraysOES:names(ctx,a,glGenVertexArrays);break;
    case Op::glIsVertexArrayOES:return glIsVertexArray(a[0]);
    case Op::glBindVertexArray:case Op::glBindVertexArrayOES:
        if (ctx.checked([&]{glBindVertexArray(a[0]);})) {
            if (a[0]) ctx.vaos.try_emplace(a[0]);
            ctx.vao=a[0];
        }
        break;
    case Op::glDeleteVertexArrays:case Op::glDeleteVertexArraysOES: {
        require(a[0]<=65536,"array count");
        const auto values=a.array<GLuint>(a[1],a[0]);
        if (ctx.checked([&]{glDeleteVertexArrays(a[0],values.data());})) {
            for (const auto id:values) {
                if (id==ctx.vao) ctx.vao=0;
                ctx.vaos.erase(id);
            }
        }
        break;
    }
    case Op::glVertexAttribDivisor:
        if (a[0]>=Word(ctx.max_attribs)) return fail(ctx,GL_INVALID_VALUE);
        if (ctx.checked([&]{glVertexAttribDivisor(a[0],a[1]);})) ctx.vertex().arrays[a[0]].divisor=a[1];
        break;
    case Op::glGenTransformFeedbacks:names(ctx,a,glGenTransformFeedbacks);break;
    case Op::glDeleteTransformFeedbacks:removeNames(a,glDeleteTransformFeedbacks);break;
    case Op::glGenQueries:names(ctx,a,glGenQueries);break;
    case Op::glGenSamplers:names(ctx,a,glGenSamplers);break;
    case Op::glDeleteQueries:removeNames(a,glDeleteQueries);break;
    case Op::glDeleteSamplers:removeNames(a,glDeleteSamplers);break;
    case Op::glGenBuffers:names(ctx,a,glGenBuffers);break;
    case Op::glGenTextures:names(ctx,a,glGenTextures);break;
    case Op::glGenFramebuffers:names(ctx,a,glGenFramebuffers);break;
    case Op::glGenRenderbuffers:names(ctx,a,glGenRenderbuffers);break;
    case Op::glDeleteTextures:removeNames(a,glDeleteTextures);break;
    case Op::glDeleteRenderbuffers:removeNames(a,glDeleteRenderbuffers);break;
    case Op::glDeleteFramebuffers:removeNames(a,glDeleteFramebuffers);break;
    case Op::glDeleteBuffers:case Op::glBindBuffer:case Op::glBufferData:case Op::glBufferSubData:
    case Op::glBindBufferRange:case Op::glBindBufferBase:case Op::glCopyBufferSubData:
    case Op::glGetBufferPointerv:case Op::glMapBufferRange:case Op::glFlushMappedBufferRange:
    case Op::glUnmapBuffer:return glBuffers(op,ctx,a);
    case Op::glVertexAttrib1fv:vertexValue<1>(a,glVertexAttrib1fv);break;
    case Op::glVertexAttrib2fv:vertexValue<2>(a,glVertexAttrib2fv);break;
    case Op::glVertexAttrib3fv:vertexValue<3>(a,glVertexAttrib3fv);break;
    case Op::glVertexAttrib4fv:vertexValue<4>(a,glVertexAttrib4fv);break;
    case Op::glGetVertexAttribPointerv: {
        if (a[0]>=Word(ctx.max_attribs)) return fail(ctx,GL_INVALID_VALUE);
        if (a[1]!=GL_VERTEX_ATTRIB_ARRAY_POINTER) return fail(ctx,GL_INVALID_ENUM);
        a.store(a[2],ctx.vertex().arrays[a[0]].address);
        break;
    }
    case Op::glEnableVertexAttribArray:case Op::glDisableVertexAttribArray: {
        if (a[0]>=Word(ctx.max_attribs)) return fail(ctx,GL_INVALID_VALUE);
        const bool enabled=op==Op::glEnableVertexAttribArray;
        (enabled?glEnableVertexAttribArray:glDisableVertexAttribArray)(a[0]);
        ctx.vertex().arrays[a[0]].enabled=enabled;
        break;
    }
    case Op::glVertexAttribIPointer:case Op::glVertexAttribPointer:
    case Op::glVertexPointer:case Op::glTexCoordPointer: {
        const bool integer=op==Op::glVertexAttribIPointer;
        const bool attr=integer || op==Op::glVertexAttribPointer;
        const auto index=attr?a[0]:(op==Op::glVertexPointer?legacyVertex:legacyTexcoord);
        const auto size=a[attr?1:0],type=a[attr?2:1];
        const unsigned strideArg=integer?3:attr?4:2;
        const auto stride=a[strideArg],p=a[strideArg+1];
        if ((attr && index>=Word(ctx.max_attribs)) || size<(attr?1u:2u) || size>4 || stride>INT32_MAX)
            return fail(ctx,GL_INVALID_VALUE);
        if (!bytesPerComponent(type)) return fail(ctx,GL_INVALID_ENUM);
        auto& previous=ctx.vertex().arrays[index];
        ArrayView next;
        next.size=size;next.type=type;next.stride=stride;next.address=p;next.buffer=ctx.vbo;
        next.normalized=attr && !integer?a[3]:0;
        next.integer=integer;
        next.divisor=previous.divisor;
        next.enabled=previous.enabled;
        next.initialized=true;
        // Keep the old client allocation alive across validation. A rejected
        // pointer call leaves the old array (including its host pointer) live.
        next.data.swap(previous.data);
        if (!next.buffer && ctx.vao) {
            if (p) { previous.data.swap(next.data);return fail(ctx,GL_INVALID_OPERATION); }
            next.initialized=false;
            next.data={};
        } else if (!next.buffer && next.data.empty()) next.data.resize(16);
        if (ctx.checked([&]{ bindView(index,next); })) previous=std::move(next);
        else previous.data.swap(next.data);
        break;
    }
    case Op::glDrawArraysInstanced:case Op::glDrawElementsInstanced:case Op::glDrawRangeElements:
    case Op::glDrawArrays:case Op::glDrawElements:return draw(op,ctx,a);
    default:return glExtended(op,ctx,a);
    }
    return 0;
}

Word Bridge::Impl::draw(Op op,Context& ctx,const Arguments& a) {
    const bool ranged=op==Op::glDrawRangeElements;
    const bool indexed=ranged || op==Op::glDrawElements || op==Op::glDrawElementsInstanced;
    const auto count=a[ranged?3:indexed?1:2];
    const auto instances=op==Op::glDrawArraysInstanced?a[3]:op==Op::glDrawElementsInstanced?a[4]:1u;
    if (count>INT32_MAX || instances>INT32_MAX || (!indexed && a[1]>INT32_MAX)
            || (ranged && a[2]<a[1])) return fail(ctx,GL_INVALID_VALUE);
    const bool active=count && instances;
    auto& vertex=ctx.vertex();
    bool clients=false;
    const std::vector<GLboolean>* inputs=nullptr;
    std::vector<GLuint> inactive;
    for (const auto& [index,v]:vertex.arrays) {
        if (!v.enabled) continue;
        if (!v.initialized && active) {
            if (!inputs) inputs=programInputs(ctx);
            if (!inputs || index>=inputs->size() || (*inputs)[index])
                return fail(ctx,GL_INVALID_OPERATION);
            inactive.push_back(index);
            continue;
        }
        clients|=!v.buffer;
    }
    std::vector<GLubyte> indices;
    const void* elements=nullptr;
    std::size_t vertices=std::size_t{a[1]}+count;
    const auto type=indexed?a[ranged?4:2]:0u;
    if (indexed) {
        const auto address=a[ranged?5:3];
        const auto step=type==GL_UNSIGNED_BYTE?1u:type==GL_UNSIGNED_SHORT?2u:type==GL_UNSIGNED_INT?4u:0u;
        if (!step) return fail(ctx,GL_INVALID_ENUM);
        const auto bytes=active?product(count,step):0;
        const GLubyte* scan=nullptr;
        if (vertex.ebo) {
            elements=offsetPointer(address);
            if (active && std::uint64_t{address}+bytes>vertex.ebo->size) return fail(ctx,GL_INVALID_OPERATION);
            if (clients && active) {
                if (vertex.ebo->mapping.native) return fail(ctx,GL_INVALID_OPERATION);
                if (!vertex.ebo->data.empty()) scan=vertex.ebo->data.data()+address;
                else {
                    // A GPU write (PBO or transform feedback) invalidates the
                    // CPU mirror. Read just the index range for this mixed draw.
                    indices.resize(bytes);
                    auto* source=glMapBufferRange(GL_ELEMENT_ARRAY_BUFFER,address,bytes,GL_MAP_READ_BIT);
                    if (!source) return fail(ctx,GL_INVALID_OPERATION);
                    std::memcpy(indices.data(),source,bytes);
                    if (!glUnmapBuffer(GL_ELEMENT_ARRAY_BUFFER)) return fail(ctx,GL_INVALID_OPERATION);
                    scan=indices.data();
                }
            }
        } else {
            indices=a.array<GLubyte>(address,bytes);
            elements=scan=indices.data();
        }
        if (clients) {
            vertices=0;
            const auto marker=UINT32_MAX>>((4-step)*8);
            for (std::size_t i=0;i<bytes;i+=step) {
                Word value=0;
                std::memcpy(&value,scan+i,step);
                if (ctx.restart && value==marker) continue;
                vertices=std::max(vertices,std::size_t(value)+1);
            }
        }
    }
    if (clients && active && vertices) {
        std::size_t available=transferLimit;
        for (auto& [index,v]:vertex.arrays) {
            if (!v.enabled || v.buffer || !v.initialized) continue;
            const auto width=attributeBytes(v);
            const auto last=v.divisor?(instances-1)/v.divisor:vertices-1;
            const auto size=product(last,v.stride?Word(v.stride):width)+width;
            require(size<=available,"vertex transfer limit");
            available-=size;
            a.readable(v.address,size);
            v.data.resize(size);
            a.read(v.address,v.data.data(),size);
            stats.uploaded_bytes+=size;
        }
        if (ctx.vbo) {
            const auto it=ctx.shared->buffers.find(ctx.vbo->name);
            if (it==ctx.shared->buffers.end() || it->second!=ctx.vbo) return fail(ctx,GL_INVALID_OPERATION);
            glBindBuffer(GL_ARRAY_BUFFER,0);
        }
        for (const auto& [index,v]:vertex.arrays)
            if (v.enabled && v.initialized && !v.buffer) bindView(index,v);
        if (ctx.vbo) glBindBuffer(GL_ARRAY_BUFFER,ctx.vbo->name);
    }
    // No host state changes before guest validation completes. Only native
    // draws are bracketed. Keep the guest's enabled mask intact.
    for (const auto index:inactive) glDisableVertexAttribArray(index);
    switch (op) {
    case Op::glDrawRangeElements:glDrawRangeElements(a[0],a[1],a[2],count,type,elements);break;
    case Op::glDrawElementsInstanced:glDrawElementsInstanced(a[0],count,type,elements,instances);break;
    case Op::glDrawArraysInstanced:glDrawArraysInstanced(a[0],a[1],count,instances);break;
    case Op::glDrawElements:glDrawElements(a[0],count,type,elements);break;
    default:glDrawArrays(a[0],a[1],count);break;
    }
    for (const auto index:inactive) glEnableVertexAttribArray(index);
    ++stats.draws;
    return 0;
}

Word Bridge::Impl::legacy(Op op,Context& ctx,const Arguments& a) {
    const bool modern=ctx.api>=2;
    if ((op==Op::glGenFramebuffersOES || op==Op::glDeleteFramebuffersOES) && a.scalar<GLsizei>(0)<0)
        return fail(ctx,GL_INVALID_VALUE);
    // OES framebuffer functions have core equivalents in GLES 2.
    switch (op) {
    case Op::glBlendFuncSeparateOES:
        if (modern) return a.invoke(glBlendFuncSeparate);
        return a.invoke(fixedFunction<decltype(&glBlendFuncSeparate)>("glBlendFuncSeparateOES"));
    case Op::glFramebufferTexture2DOES:
        if (modern) return a.invoke(glFramebufferTexture2D);
        return a.invoke(fixedFunction<decltype(&glFramebufferTexture2D)>("glFramebufferTexture2DOES"));
    case Op::glBindFramebufferOES:
        if (modern) return a.invoke(glBindFramebuffer);
        return a.invoke(fixedFunction<decltype(&glBindFramebuffer)>("glBindFramebufferOES"));
    case Op::glCheckFramebufferStatusOES:
        if (modern) return a.invoke(glCheckFramebufferStatus);
        return a.invoke(fixedFunction<decltype(&glCheckFramebufferStatus)>("glCheckFramebufferStatusOES"));
    case Op::glGenFramebuffersOES:
        names(ctx,a,modern?glGenFramebuffers:fixedFunction<decltype(&glGenFramebuffers)>("glGenFramebuffersOES"));
        return 0;
    case Op::glDeleteFramebuffersOES:
        removeNames(a,modern?glDeleteFramebuffers:fixedFunction<decltype(&glDeleteFramebuffers)>("glDeleteFramebuffersOES"));
        return 0;
    default:break;
    }
    if (modern) return fail(ctx,GL_INVALID_OPERATION);
    switch (op) {
#define FIXED(name,...) case Op::name:return a.invoke(fixedFunction<void(*)(__VA_ARGS__)>(#name))
    FIXED(glMatrixMode,GLenum);
    FIXED(glLoadIdentity);
    FIXED(glPushMatrix);
    FIXED(glPopMatrix);
    FIXED(glColor4f,float,float,float,float);
    FIXED(glTranslatef,float,float,float);
    FIXED(glRotatef,float,float,float,float);
    FIXED(glTexEnvf,GLenum,GLenum,float);
    case Op::glDrawTexfOES:
        a.invoke(fixedFunction<void(*)(float,float,float,float,float)>("glDrawTexfOES"));
        ++stats.draws;
        return 0;
    FIXED(glOrthof,float,float,float,float,float,float);
#undef FIXED
    case Op::glVertexPointer:case Op::glTexCoordPointer:return glArrays(op,ctx,a);
    case Op::glEnableClientState:case Op::glDisableClientState: {
        if (a[0]!=legacyVertex && a[0]!=legacyTexcoord) return fail(ctx,GL_INVALID_ENUM);
        const bool enabled=op==Op::glEnableClientState;
        ctx.vertex().arrays[a[0]].enabled=enabled;
        fixedFunction<void(*)(GLenum)>(enabled?"glEnableClientState":"glDisableClientState")(a[0]);
        return 0;
    }
    default:throw std::invalid_argument("GLES1 operation unavailable");
    }
}
}
