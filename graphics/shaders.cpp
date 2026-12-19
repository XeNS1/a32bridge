#include "internal.h"
namespace a32bridge::graphics {
namespace {
constexpr auto textLimit=4u*1024*1024;
void source(const Arguments& a) {
    const auto count=a[1];
    require(count<=4096,"shader string count");
    const auto pointers=a.array<Word>(a[2],count);
    const auto lengths=a[3]?a.array<GLint>(a[3],count):std::vector<GLint>(count,-1);
    std::vector<std::string> strings(count);
    std::vector<const char*> data(count);
    std::size_t remaining=textLimit;
    for (std::size_t i=0;i<count;++i) {
        if (lengths[i]<0) {
            strings[i]=a.string(pointers[i],remaining+1);
        } else {
            require(static_cast<Word>(lengths[i])<=remaining,"shader source limit");
            strings[i].resize(lengths[i]);
            a.read(pointers[i],strings[i].data(),strings[i].size());
        }
        remaining-=strings[i].size();
        data[i]=strings[i].c_str();
    }
    glShaderSource(a[0],count,data.data(),a[3]?lengths.data():nullptr);
}

void copyText(const Arguments& a,Word out,Word lenAddr,const std::vector<char>& data,GLsizei written) {
    require(written>=0 && (!written || std::size_t(written)<data.size()),"driver output length");
    if (!data.empty()) a.write(out,data.data(),written+1);
    if (lenAddr) a.store(lenAddr,written);
}
std::size_t components(GLenum type) {
    switch (type) {
    case GL_FLOAT_MAT2x3:case GL_FLOAT_MAT3x2:return 6;
    case GL_FLOAT_MAT2x4:case GL_FLOAT_MAT4x2:return 8;
    case GL_FLOAT_MAT3x4:case GL_FLOAT_MAT4x3:return 12;
    case GL_UNSIGNED_INT_VEC2:case GL_FLOAT_VEC2:case GL_BOOL_VEC2:case GL_INT_VEC2:return 2;
    case GL_UNSIGNED_INT_VEC3:case GL_FLOAT_VEC3:case GL_BOOL_VEC3:case GL_INT_VEC3:return 3;
    case GL_UNSIGNED_INT_VEC4:case GL_FLOAT_VEC4:case GL_BOOL_VEC4:case GL_INT_VEC4:case GL_FLOAT_MAT2:return 4;
    case GL_FLOAT_MAT3:return 9;
    case GL_FLOAT_MAT4:return 16;
    default:return 1;
    }
}
struct UniformInfo {
    std::size_t width=0; // glGetUniform* writes just one element.
    Word remaining=0;   // Zero for non-arrays, even if count > 1.
};
UniformInfo uniformInfo(GLuint program,GLint location) {
    if (location<0) return {};
    GLint count=0,length=0;
    glGetProgramiv(program,GL_ACTIVE_UNIFORMS,&count);
    glGetProgramiv(program,GL_ACTIVE_UNIFORM_MAX_LENGTH,&length);
    require(length>=0 && length<=65536 && count>=0 && count<=65536,"active uniforms limit");
    std::vector<char> buf(length);
    for (int i=0;i<count;++i) {
        GLsizei used=0;
        GLint size=0;
        GLenum type=0;
        glGetActiveUniform(program,i,length,&used,&size,&type,buf.data());
        const std::string_view key(buf.data(),used);
        const bool array=size>0 && (size>1 || key.ends_with("[0]"));
        if (glGetUniformLocation(program,buf.data())==location)
            return {components(type),array?Word(size):0};
        if (size<=1) continue;
        const auto at=key.find("[0]");
        if (at==std::string::npos) continue;
        for (int j=1;j<size;++j) {
            std::string item(key);
            item.replace(at+1,1,std::to_string(j));
            if (glGetUniformLocation(program,item.c_str())==location)
                return {components(type),Word(size-j)};
        }
    }
    return {};
}

// Resolve the destination only for a known shorter source or a client array
// that ends in inaccessible memory. No program queries on ordinary uploads.
struct UniformUpload {
    const Arguments& a;
    Context& ctx;
    Report& stats;

    Word count(Word address,Word stride,Word n) const {
        const auto bytes=product(n,stride);
        if (!bytes) return 0;
        GuestMemory::Fault fault{};
        if (address && a.memory.access(address,bytes,Read,&fault)) return n;
        // Preserve strict bridge diagnostics for invalid pointers, wraparound
        // and missing file backing. Never change guest page permissions.
        if (!address || fault.address<=address || fault.kind==GuestMemory::Fault::Backing ||
            std::uint64_t{address}+bytes>(std::uint64_t{1}<<32))
            Arguments::rangeError("guest read range",address,bytes,address?&fault:nullptr);

        const auto available=fault.address-address;
        if (n>1 && available>=stride) {
            GLint program=0;
            glGetIntegerv(GL_CURRENT_PROGRAM,&program);
            if (program) {
                // GLES ignores excess elements only for an actual array.
                // Resolve nonzero indices by name, not location arithmetic.
                const auto info=uniformInfo(program,a.scalar<GLint>(0));
                if (info.remaining && info.remaining<=available/stride) return info.remaining;
            }
        }
        // The guest cannot supply the full update. Reject this operation
        // atomically, leaving the previous values and all earlier errors intact.
        auto& issue=stats.uniform_fault;
        issue={issue.total+1,stats.swaps,stats.last_call,address,Word(bytes),available};
        ctx.remember(GL_INVALID_OPERATION);
        return 0;
    }
    template<class T,class Submit>
    void send(Word address,Word width,Submit submit,Word bound=0) const {
        const auto n=count(address,width*sizeof(T),bound?bound:a[1]);
        if (!n && a[1]) return;
        if (bound) {
            const auto declared=std::size_t(a[1])*width*sizeof(T);
            ++stats.bounded_uniforms;
            stats.uniform_bytes_saved+=declared-std::size_t(n)*width*sizeof(T);
            if (address%kGuestPageSize+declared>kGuestPageSize &&
                !a.memory.access(address,declared,Read)) ++stats.uniform_page_crossings;
        }
        const auto length=n*width; // count checked the full byte size.
        std::array<T,16> local;
        std::vector<T> large;
        if (length>local.size()) large.resize(length);
        T* data=large.empty()?local.data():large.data();
        a.read(address,data,length);
        submit(n,n?data:nullptr);
    }
    template<class T> void vector(Word width,void(*fn)(GLint,GLsizei,const T*),Word bound=0) const {
        send<T>(a[2],width,[&](GLsizei n,const T* data){fn(a[0],n,data);},bound);
    }
    void matrix(Word width,void(*fn)(GLint,GLsizei,GLboolean,const GLfloat*)) const {
        send<GLfloat>(a[3],width,[&](GLsizei n,const GLfloat* data){fn(a[0],n,a[2],data);});
    }
};
}
Word Bridge::Impl::gl(Op op,Context& ctx,const Arguments& a,Word bound) {
    const UniformUpload upload{a,ctx,stats};
    if (op==Op::glLinkProgram || op==Op::glProgramBinary || op==Op::glProgramBinaryOES ||
        op==Op::glDeleteProgram) ctx.shared->programInputs.erase(a[0]);
    switch (op) {
    case Op::glUniform1fv:case Op::glUniform2fv:case Op::glUniform3fv:case Op::glUniform4fv:
    case Op::glUniform1iv:case Op::glUniform2iv:case Op::glUniform3iv:case Op::glUniform4iv:
    case Op::glUniform1uiv:case Op::glUniform2uiv:case Op::glUniform3uiv:case Op::glUniform4uiv:
    case Op::glUniformMatrix2x3fv:case Op::glUniformMatrix3x2fv:case Op::glUniformMatrix2x4fv:
    case Op::glUniformMatrix3x4fv:case Op::glUniformMatrix4x2fv:case Op::glUniformMatrix4x3fv:
    case Op::glUniformMatrix2fv:case Op::glUniformMatrix3fv:case Op::glUniformMatrix4fv:
        if (a.scalar<GLsizei>(1)<0) return fail(ctx,GL_INVALID_VALUE);
        if (a[0]==UINT32_MAX) return 0;
        break;
    default:break;
    }
    if ((op==Op::glEnable || op==Op::glDisable) && a[0]==GL_PRIMITIVE_RESTART_FIXED_INDEX) {
        const bool enabled=op==Op::glEnable;
        if (ctx.checked([&]{(enabled?glEnable:glDisable)(a[0]);})) ctx.restart=enabled;
        return 0;
    }
    switch (op) {
#define A32_SCALAR(tag,name) case Op::name: return a.invoke(&name);
#define A32_GLES(tag,name)
#define A32_GL1(tag,name)
#define A32_EGL(tag,name)
#define A32_ANDROID(tag,name)
#include "entries.inc"
#undef A32_GLES
#undef A32_SCALAR
#undef A32_GL1
#undef A32_EGL
#undef A32_ANDROID
    case Op::glGetError: {
        const auto code=ctx.nextError();
        if (code!=GL_NO_ERROR) ++stats.gl_errors;
        return code;
    }
    case Op::glGetStringi:
        return persistent(a.memory,reinterpret_cast<const char*>(glGetStringi(a[0],a[1])));
    case Op::glGetString:
        return persistent(a.memory,reinterpret_cast<const char*>(glGetString(a[0])));
    case Op::glCompileShader:
        glCompileShader(a[0]);++stats.compiled_shaders;break;
    case Op::glLinkProgram:
        glLinkProgram(a[0]);++stats.linked_programs;break;
    case Op::glShaderSource:
        if (a.scalar<GLsizei>(1)<0) return fail(ctx,GL_INVALID_VALUE);
        source(a);
        break;
    case Op::glShaderBinary: {
        if (a.scalar<GLsizei>(0)<0 || a.scalar<GLsizei>(4)<0) return fail(ctx,GL_INVALID_VALUE);
        const auto shaders=a.array<GLuint>(a[1],a[0]);
        const auto binary=a.array<GLubyte>(a[3],a[4]);
        glShaderBinary(a[0],shaders.data(),a[2],binary.data(),a[4]);
        break;
    }
    case Op::glGetFragDataLocation:return glGetFragDataLocation(a[0],a.string(a[1]).c_str());
    case Op::glGetUniformBlockIndex:return glGetUniformBlockIndex(a[0],a.string(a[1]).c_str());
    case Op::glGetAttribLocation: return glGetAttribLocation(a[0],a.string(a[1]).c_str());
    case Op::glGetUniformLocation: return glGetUniformLocation(a[0],a.string(a[1]).c_str());
    case Op::glBindAttribLocation: glBindAttribLocation(a[0],a[1],a.string(a[2]).c_str());break;
    case Op::glGetShaderInfoLog:
    case Op::glGetProgramInfoLog:
    case Op::glGetShaderSource: {
        if (a.scalar<GLsizei>(1)<0) return fail(ctx,GL_INVALID_VALUE);
        require(a[1]<=textLimit,"shader log limit");
        a.writable(a[3],a[1]);
        if (a[2]) a.writable(a[2],4);
        std::vector<char> text(a[1]);
        GLsizei n=0;
        const auto fn=op==Op::glGetShaderSource?glGetShaderSource:
                      op==Op::glGetShaderInfoLog?glGetShaderInfoLog:glGetProgramInfoLog;
        if (!ctx.checked([&]{ fn(a[0],a[1],&n,text.data()); })) break;
        copyText(a,a[3],a[2],text,n);
        break;
    }
    case Op::glGetTransformFeedbackVarying:
    case Op::glGetActiveUniform:
    case Op::glGetActiveAttrib: {
        if (a.scalar<GLsizei>(2)<0) return fail(ctx,GL_INVALID_VALUE);
        require(a[2]<=textLimit,"active name limit");
        const auto size=a[4],type=a[5],name=a[6];
        if (a[3]) a.writable(a[3],4);
        a.writable(size,4);a.writable(type,4);a.writable(name,a[2]);
        GLsizei n=0;
        GLint elements=0;
        GLenum kind=0;
        std::vector<char> text(a[2]);
        const auto fn=op==Op::glGetActiveUniform?glGetActiveUniform:
                      op==Op::glGetTransformFeedbackVarying?glGetTransformFeedbackVarying:glGetActiveAttrib;
        if (!ctx.checked([&]{ fn(a[0],a[1],a[2],&n,&elements,&kind,text.data()); })) break;
        copyText(a,name,a[3],text,n);
        a.store(size,elements);a.store(type,kind);
        break;
    }
    case Op::glGetShaderPrecisionFormat: {
        GLint range[2]{},precision=0;
        a.writable(a[2],8);a.writable(a[3],4);
        if (!ctx.checked([&]{ glGetShaderPrecisionFormat(a[0],a[1],range,&precision); })) break;
        a.write(a[2],range,2);a.store(a[3],precision);
        break;
    }
    case Op::glGetAttachedShaders: {
        GLsizei count=0;
        if (a.scalar<GLsizei>(1)<0) return fail(ctx,GL_INVALID_VALUE);
        a.writable(a[3],product(a[1],4));
        if (a[2]) a.writable(a[2],4);
        std::vector<GLuint> names(a[1]);
        if (!ctx.checked([&]{ glGetAttachedShaders(a[0],a[1],&count,names.data()); })) break;
        require(count>=0 && static_cast<Word>(count)<=a[1],"attached shader count");
        if (a[2]) a.store(a[2],count);
        a.write(a[3],names.data(),count);
        break;
    }
    case Op::glGetUniformfv:case Op::glGetUniformiv:case Op::glGetUniformuiv: {
        const auto n=uniformInfo(a[0],a[1]).width;
        if (!n) return fail(ctx,GL_INVALID_OPERATION);
        if (op==Op::glGetUniformfv) {
            GLfloat data[16]{};
            if (!ctx.checked([&]{ glGetUniformfv(a[0],a[1],data); })) break;
            a.write(a[2],data,n);
        } else if (op==Op::glGetUniformuiv) {
            GLuint data[16]{};
            if (!ctx.checked([&]{ glGetUniformuiv(a[0],a[1],data); })) break;
            a.write(a[2],data,n);
        } else {
            GLint data[16]{};
            if (!ctx.checked([&]{ glGetUniformiv(a[0],a[1],data); })) break;
            a.write(a[2],data,n);
        }
        break;
    }
    case Op::glUniform1fv:upload.vector(1,glUniform1fv);break;
    case Op::glUniform2fv:upload.vector(2,glUniform2fv);break;
    case Op::glUniform3fv:upload.vector(3,glUniform3fv);break;
    case Op::glUniform4fv: {
        if (bound) {
            // Resolve the base in the current context. Locations may be
            // recycled by a relink or another program in the same frame.
            GLint program=0;
            glGetIntegerv(GL_CURRENT_PROGRAM,&program);
            if (!program || a.scalar<GLint>(0)<0 ||
                glGetUniformLocation(program,uniform_source->name.c_str())!=a.scalar<GLint>(0))
                bound=0;
        }
        upload.vector(4,glUniform4fv,bound);
        break;
    }
    case Op::glUniform1iv:upload.vector(1,glUniform1iv);break;
    case Op::glUniform2iv:upload.vector(2,glUniform2iv);break;
    case Op::glUniform3iv:upload.vector(3,glUniform3iv);break;
    case Op::glUniform4iv:upload.vector(4,glUniform4iv);break;
    case Op::glUniform1uiv:upload.vector(1,glUniform1uiv);break;
    case Op::glUniform2uiv:upload.vector(2,glUniform2uiv);break;
    case Op::glUniform3uiv:upload.vector(3,glUniform3uiv);break;
    case Op::glUniform4uiv:upload.vector(4,glUniform4uiv);break;
    case Op::glUniformMatrix2x3fv:upload.matrix(6,glUniformMatrix2x3fv);break;
    case Op::glUniformMatrix3x2fv:upload.matrix(6,glUniformMatrix3x2fv);break;
    case Op::glUniformMatrix2x4fv:upload.matrix(8,glUniformMatrix2x4fv);break;
    case Op::glUniformMatrix4x2fv:upload.matrix(8,glUniformMatrix4x2fv);break;
    case Op::glUniformMatrix3x4fv:upload.matrix(12,glUniformMatrix3x4fv);break;
    case Op::glUniformMatrix4x3fv:upload.matrix(12,glUniformMatrix4x3fv);break;
    case Op::glUniformMatrix2fv:upload.matrix(4,glUniformMatrix2fv);break;
    case Op::glUniformMatrix3fv:upload.matrix(9,glUniformMatrix3fv);break;
    case Op::glUniformMatrix4fv:upload.matrix(16,glUniformMatrix4fv);break;
    default: return glData(op,ctx,a);
    }
    return 0;
}
}
