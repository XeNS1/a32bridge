#pragma once
#include "bridge.h"
#include "arguments.h"
#include "operation_name.h"
#include <EGL/egl.h>
#include <GLES3/gl3.h>
#include <unordered_map>
#include <set>

namespace a32bridge::graphics {
enum class Op : Word {
#define A32_EGL(tag,name) name=tag,
#define A32_SCALAR A32_EGL
#define A32_GLES A32_EGL
#define A32_GL1 A32_EGL
#define A32_ANDROID A32_EGL
#include "entries.inc"
#undef A32_EGL
#undef A32_SCALAR
#undef A32_GLES
#undef A32_GL1
#undef A32_ANDROID
};
// A GLuint may be reused while a deleted object is still bound in another
// context. Bindings retain the object, not just its numeric name.
struct BufferMap {
    Word address=0,offset=0,length=0;
    GLbitfield access=0;
    GLubyte* native=nullptr;
};
struct Buffer {
    Buffer(GLuint id,std::size_t& bytes):name(id),retained(bytes) {}
    Buffer(const Buffer&)=delete;
    Buffer& operator=(const Buffer&)=delete;
    ~Buffer() { retained-=data.size(); }
    void invalidate() {
        retained-=data.size();
        std::vector<GLubyte>().swap(data);
    }
    bool feedback=false;
    BufferMap mapping;
    GLuint name;
    std::size_t& retained;
    std::size_t size=0;
    std::vector<GLubyte> data;
};
using BufferRef=std::shared_ptr<Buffer>;
struct ShareGroup {
    std::unordered_map<GLuint,BufferRef> buffers;
    std::unordered_map<Word,GLsync> fences;
    // Input locations belong to the linked executable, independent of VAO.
    std::unordered_map<GLuint,std::vector<GLboolean>> programInputs;
};

struct ArrayView {
    Word address=0;
    BufferRef buffer;
    GLint size=4;
    GLenum type=GL_FLOAT;
    GLboolean normalized=GL_FALSE;
    GLsizei stride=0;
    GLuint divisor=0;
    bool enabled=false, initialized=false, integer=false;
    std::vector<std::uint8_t> data;
};
struct VertexState {
    BufferRef ebo;
    std::unordered_map<GLuint,ArrayView> arrays;
};
struct PixelLayout {
    std::size_t skip=0,row=0,pitch=0,slice=0,span=0;
};
struct PixelStore {
    Word alignment=4,row_length=0,skip_rows=0,skip_pixels=0,image_height=0,skip_images=0;
    std::optional<PixelLayout> layout(Word width,Word height,Word depth,unsigned bytes,bool volume) const;
};
struct Context {
    EGLContext native=EGL_NO_CONTEXT;
    GLint api=2;
    std::array<GLenum,8> errors{};
    void remember(GLenum error) {
        for (auto& current:errors) {
            if (current==error) return;
            if (current==GL_NO_ERROR) { current=error;return; }
        }
    }
    GLenum nextError() {
        for (auto& current:errors)
            if (current!=GL_NO_ERROR) return std::exchange(current,GL_NO_ERROR);
        return glGetError();
    }
    // Preserve errors for the guest while deciding whether to commit a
    // query's output or a shadow-buffer mutation. Never drain without bound.
    bool collectErrors() {
        for (std::size_t i=0;i<errors.size();++i) {
            const auto error=glGetError();
            if (error==GL_NO_ERROR) return i!=0;
            remember(error);
        }
        return true;
    }
    template<class Action> bool checked(Action action) {
        collectErrors();
        action();
        return !collectErrors();
    }
    BufferRef vbo,pack_buffer,unpack_buffer,copy_read,copy_write,uniform,feedback;
    BufferRef* bufferBinding(GLenum target);
    // VAOs are local to a context. The array-buffer binding is global, the
    // element buffer, format, enabled mask and divisors follow the VAO.
    GLuint vao=0;
    bool restart=false;
    VertexState initial;
    std::unordered_map<GLuint,VertexState> vaos;
    VertexState& vertex() { return vao?vaos.at(vao):initial; }
    PixelStore pack,unpack;
    GLint max_attribs=0;
    std::shared_ptr<ShareGroup> shared;
};
struct Binding {
    Word ctx=0,draw=0,read=0;
    EGLint error=EGL_SUCCESS;
};
struct Bridge::Impl {
    ~Impl();
    struct Window {
        std::shared_ptr<void> native;
        Word references;
    };
    struct Surface {
        EGLSurface native;
        std::shared_ptr<void> owner;
    };
    std::map<Word,Window> windows;
    Word next_window=0x65000010;
    FramePacer* window_pacer=nullptr;
    UniformArraySource* uniform_source=nullptr;
    std::function<void()> presented;
    Report stats;
    // std::map preserves addresses across insertions. Populate on the first
    // invocation of each symbol and use the stable counter thereafter.
    std::array<std::uint64_t*,opRange> counters{};
    std::map<Word,EGLConfig> configs;
    std::map<Word,Surface> surfaces;
    std::size_t retained_bytes=0;
    // GuestMemory may have ended its lifetime by the time the bridge itself
    // is destroyed. Retain only addresses, never a pointer to GuestMemory.
    struct MappedRange { std::weak_ptr<Buffer> owner; Word bytes; };
    std::map<Word,MappedRange> mapped_ranges;
    void reapMappings(GuestMemory& mem);
    void dropMapping(GuestMemory& mem,Buffer& buffer);
    Word glBuffers(Op op,Context& ctx,const Arguments& a);
    std::map<Word,Context> contexts;
    std::map<Word,Binding> bindings;
    std::map<std::string,Word,std::less<>> strings;
    Word next_fence=0x66000000;
    Word next_string=0x68000000;
    Word next_handle=0x63000002;
    static constexpr Word displayHandle=0x63000001;
    EGLDisplay display=EGL_NO_DISPLAY;
    bool initialized=false;
    Word active_tid=0;
    Context* active_context=nullptr;
    std::set<Word> pending;
    void releaseUnused();
    Word persistent(GuestMemory& mem,const char* value);
    void close() noexcept;
    void activate(Word tid);
    Word egl(Op op,Word tid,const Arguments& a);
    Word gl(Op op,Context& ctx,const Arguments& a,Word bound=0);
    Word glData(Op op,Context& ctx,const Arguments& a);
    Word glSync(Op op,Context& ctx,const Arguments& a);
    Word glExtended(Op op,Context& ctx,const Arguments& a);
    Word glArrays(Op op,Context& ctx,const Arguments& a);
    Word legacy(Op op,Context& ctx,const Arguments& a);
    Word draw(Op op,Context& ctx,const Arguments& a);
    static Word fail(Context& ctx,GLenum error) {
        ctx.remember(error);
        return 0;
    }
};
}
