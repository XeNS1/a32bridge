#include "internal.h"
#include <chrono>

namespace a32bridge::graphics {
namespace {
std::vector<EGLint> attributes(const Arguments& a,Word address) {
    std::vector<EGLint> out;
    if (!address) return out;
    for (int i=0;i<128;++i) {
        const auto key=a.load<EGLint>(address);
        out.push_back(key);
        if (key==EGL_NONE) return out;
        out.push_back(a.load<EGLint>(Arguments::add(address,4)));
        address=Arguments::add(address,8);
    }
    throw std::invalid_argument("EGL attribute limit");
}
EGLint attribute(const std::vector<EGLint>& attrs,EGLint key,EGLint fallback) {
    for (std::size_t i=0;i+1<attrs.size();i+=2)
        if (attrs[i]==key) fallback=attrs[i+1];
    return fallback;
}
}

Bridge::Impl::~Impl() { close(); }
void Bridge::Impl::close() noexcept {
    if (initialized) {
        eglMakeCurrent(display,EGL_NO_SURFACE,EGL_NO_SURFACE,EGL_NO_CONTEXT);
        for (auto& item:surfaces) eglDestroySurface(display,item.second.native);
        for (auto& item:contexts) eglDestroyContext(display,item.second.native);
        eglTerminate(display);
        initialized=false;
    }
    configs.clear();
    surfaces.clear();
    contexts.clear();
    pending.clear();
    active_tid=0;
    active_context=nullptr;
    for (auto& [id,b]:bindings) { b.ctx=0;b.draw=0;b.read=0; }
}

void Bridge::Impl::releaseUnused() {
    for (auto it=pending.begin();it!=pending.end();) {
        const Word h=*it;
        const auto busy=std::any_of(bindings.begin(),bindings.end(),[h](const auto& pair) {
            const auto& b=pair.second;
            return b.ctx==h || b.draw==h || b.read==h;
        });
        if (busy) { ++it;continue; }
        if (contexts.contains(h)) {
            eglDestroyContext(display,contexts.at(h).native);
            contexts.erase(h);
        } else {
            eglDestroySurface(display,surfaces.at(h).native);
            surfaces.erase(h);
        }
        it=pending.erase(it);
    }
}

void Bridge::threadExited(Word tid) {
    auto& g=*impl_;
    if (g.uniform_source) g.uniform_source->binding.take(tid);
    const auto it=g.bindings.find(tid);
    if (it==g.bindings.end()) return;
    // A different guest TID may currently own the native EGL TLS. In
    // that case its binding must stay current as this logical owner exits.
    const bool current=it->second.ctx!=0;
    if (tid==g.active_tid) {
        if (current && !eglReleaseThread()) {
            g.stats.error="eglReleaseThread on guest exit";
            throw std::runtime_error(g.stats.error);
        }
        g.active_context=nullptr;
        g.active_tid=0;
    }
    if (current) ++g.stats.thread_releases;
    g.bindings.erase(it);
    g.releaseUnused();
}

// All guest threads share one host executor. Restore the calling thread's
// actual EGL binding before using the driver's thread-local dispatch table.
void Bridge::Impl::activate(Word tid) {
    if (tid==active_tid) return;
    auto& b=bindings[tid];
    if (initialized && (b.ctx || (active_tid && bindings.at(active_tid).ctx))) {
        require(eglMakeCurrent(display,b.draw?surfaces.at(b.draw).native:EGL_NO_SURFACE,
                                            b.read?surfaces.at(b.read).native:EGL_NO_SURFACE,
                                            b.ctx?contexts.at(b.ctx).native:EGL_NO_CONTEXT),
                "EGL thread restore");
    }
    active_tid=tid;
    active_context=b.ctx?&contexts.at(b.ctx):nullptr;
}

Word Bridge::Impl::egl(Op op,Word tid,const Arguments& a) {
    auto& b=bindings.at(tid);
    auto bad=[&](EGLint code) -> Word { b.error=code;return 0; };
    auto failed=[&]() -> Word { return bad(eglGetError()); };
    auto boolean=[&](EGLBoolean ok) -> Word { return ok?EGL_TRUE:failed(); };
    auto configId=[&](EGLConfig config) {
        for (auto [id,c]:configs) if (c==config) return id;
        configs.emplace(next_handle,config);
        return next_handle++;
    };
    switch (op) {
    case Op::eglGetDisplay:
        if (a[0]) return bad(EGL_BAD_PARAMETER);
        if (!display) display=eglGetDisplay(EGL_DEFAULT_DISPLAY);
        return display?displayHandle:failed();
    case Op::eglGetError: return std::exchange(b.error,EGL_SUCCESS);
    case Op::eglGetCurrentDisplay: return b.ctx?displayHandle:0;
    case Op::eglGetCurrentContext: return b.ctx;
    case Op::eglGetCurrentSurface:
        if (a[0]==EGL_READ) return b.read;
        if (a[0]==EGL_DRAW) return b.draw;
        return bad(EGL_BAD_PARAMETER);
    case Op::eglBindAPI:
        if (a[0]!=EGL_OPENGL_ES_API) return bad(EGL_BAD_PARAMETER);
        return boolean(eglBindAPI(a[0]));
    case Op::eglQueryAPI: return eglQueryAPI();
    case Op::eglWaitGL: return boolean(eglWaitGL());
    case Op::eglWaitClient: return boolean(eglWaitClient());
    case Op::eglWaitNative: return boolean(eglWaitNative(a[0]));
    case Op::eglReleaseThread:
        if (!eglReleaseThread()) return failed();
        b={};
        active_context=nullptr;
        releaseUnused();
        return EGL_TRUE;
    default: break;
    }
    if (a[0]!=displayHandle || !display) return bad(EGL_BAD_DISPLAY);
    if (op==Op::eglInitialize) {
        if (a[1]) a.writable(a[1],4);
        if (a[2]) a.writable(a[2],4);
        EGLint major=0,minor=0;
        if (!eglInitialize(display,&major,&minor)) return failed();
        initialized=true;
        if (a[1]) a.store(a[1],major);
        if (a[2]) a.store(a[2],minor);
        return EGL_TRUE;
    }
    if (op==Op::eglTerminate) { close();return EGL_TRUE; }
    if (!initialized) return bad(EGL_NOT_INITIALIZED);
    switch (op) {
    case Op::eglChooseConfig:
    case Op::eglGetConfigs: {
        const bool choose=op==Op::eglChooseConfig;
        const auto at=choose?2:1;
        const auto dest=a[at],count=a[at+2];
        const auto cap=a.scalar<EGLint>(at+1);
        if (!count || (dest && cap<0)) return bad(EGL_BAD_PARAMETER);
        const auto attrs=attributes(a,choose?a[1]:0);
        a.writable(count,4);
        const EGLint limit=dest?std::min(cap,4096):0;
        a.writable(dest,limit*4);
        std::vector<EGLConfig> out(limit?limit:1);
        EGLint n=0;
        const auto ok=choose?eglChooseConfig(display,attrs.empty()?nullptr:attrs.data(),dest?out.data():nullptr,limit,&n)
                            :eglGetConfigs(display,dest?out.data():nullptr,limit,&n);
        if (!ok) return failed();
        require(n>=0 && (!dest || n<=limit),"EGL config count");
        if (dest) for (int i=0;i<n;++i) a.store(Arguments::add(dest,i*4),configId(out[i]));
        a.store(count,n);
        return EGL_TRUE;
    }
    case Op::eglQueryString: {
        const auto* value=eglQueryString(display,a[1]);
        if (!value) return failed();
        return persistent(a.memory,value);
    }
    case Op::eglGetConfigAttrib:
    case Op::eglQuerySurface:
    case Op::eglQueryContext: {
        EGLint value=0;
        if (!a[3]) return bad(EGL_BAD_PARAMETER);
        a.writable(a[3],4);
        if (op==Op::eglGetConfigAttrib) {
            if (!configs.contains(a[1])) return bad(EGL_BAD_CONFIG);
            if (!eglGetConfigAttrib(display,configs.at(a[1]),a[2],&value)) return failed();
        } else if (op==Op::eglQueryContext) {
            if (!contexts.contains(a[1])) return bad(EGL_BAD_CONTEXT);
            if (!eglQueryContext(display,contexts.at(a[1]).native,a[2],&value)) return failed();
        } else {
            if (!surfaces.contains(a[1])) return bad(EGL_BAD_SURFACE);
            if (!eglQuerySurface(display,surfaces.at(a[1]).native,a[2],&value)) return failed();
        }
        a.store(a[3],value);
        return EGL_TRUE;
    }
    case Op::eglCreateContext: {
        if (!configs.contains(a[1])) return bad(EGL_BAD_CONFIG);
        if (a[2] && (!contexts.contains(a[2]) || pending.contains(a[2]))) return bad(EGL_BAD_CONTEXT);
        const auto attrs=attributes(a,a[3]);
        const auto version=attribute(attrs,EGL_CONTEXT_CLIENT_VERSION,1);
        if (version<1 || version>3) return bad(EGL_BAD_MATCH);
        if (contexts.size()>=16) return bad(EGL_BAD_ALLOC);
        auto& ctx=contexts[next_handle];
        ctx.api=version;
        ctx.shared=a[2]?contexts.at(a[2]).shared:std::make_shared<ShareGroup>();
        ctx.native=eglCreateContext(display,configs.at(a[1]),
            a[2]?contexts.at(a[2]).native:EGL_NO_CONTEXT,attrs.empty()?nullptr:attrs.data());
        if (!ctx.native) { contexts.erase(next_handle);return failed(); }
        return next_handle++;
    }
    case Op::eglCreateWindowSurface:
    case Op::eglCreatePbufferSurface: {
        if (!configs.contains(a[1])) return bad(EGL_BAD_CONFIG);
        if (surfaces.size()>=32) return bad(EGL_BAD_ALLOC);
        const bool pbuffer=op==Op::eglCreatePbufferSurface;
        const auto attrs=attributes(a,a[pbuffer?2:3]);
        const auto* list=attrs.empty()?nullptr:attrs.data();
        EGLSurface surface=EGL_NO_SURFACE;
        std::shared_ptr<void> owner;
        if (pbuffer) {
            const auto w=attribute(attrs,EGL_WIDTH,0),h=attribute(attrs,EGL_HEIGHT,0);
            if (w<0 || h<0 || w>8192 || h>8192 || w*h>16777216) return bad(EGL_BAD_ATTRIBUTE);
            surface=eglCreatePbufferSurface(display,configs.at(a[1]),list);
        } else {
            const auto it=windows.find(a[2]);
            if (it==windows.end()) return bad(EGL_BAD_NATIVE_WINDOW);
            owner=it->second.native;
            surface=eglCreateWindowSurface(display,configs.at(a[1]),
                                   reinterpret_cast<EGLNativeWindowType>(owner.get()),list);
        }
        if (!surface) return failed();
        surfaces.emplace(next_handle,Surface{surface,std::move(owner)});
        return next_handle++;
    }
    case Op::eglMakeCurrent: {
        if (a[3] && (!contexts.contains(a[3]) || pending.contains(a[3]))) return bad(EGL_BAD_CONTEXT);
        for (const auto s:{a[1],a[2]})
            if (s && (!surfaces.contains(s) || pending.contains(s))) return bad(EGL_BAD_SURFACE);
        for (auto [id,other]:bindings) {
            if (id==tid) continue;
            if (a[3] && other.ctx==a[3]) return bad(EGL_BAD_ACCESS);
            for (auto s:{a[1],a[2]}) if (s && (other.draw==s || other.read==s)) return bad(EGL_BAD_ACCESS);
        }
        if (!eglMakeCurrent(display,a[1]?surfaces.at(a[1]).native:EGL_NO_SURFACE,
                            a[2]?surfaces.at(a[2]).native:EGL_NO_SURFACE,
                            a[3]?contexts.at(a[3]).native:EGL_NO_CONTEXT)) return failed();
        b.draw=a[1];b.read=a[2];b.ctx=a[3];
        active_context=b.ctx?&contexts.at(b.ctx):nullptr;
        releaseUnused();
        if (b.ctx) {
            auto& ctx=contexts.at(b.ctx);
            if (ctx.api>=2 && !ctx.max_attribs) glGetIntegerv(GL_MAX_VERTEX_ATTRIBS,&ctx.max_attribs);
            const auto info=[](GLenum key) -> std::string {
                const auto* s=glGetString(key);
                return s?reinterpret_cast<const char*>(s):"";
            };
            stats.renderer=info(GL_RENDERER);
            stats.version=info(GL_VERSION);
            if (ctx.api>=2) stats.shading_language=info(GL_SHADING_LANGUAGE_VERSION);
        }
        return EGL_TRUE;
    }
    case Op::eglDestroyContext:
    case Op::eglDestroySurface: {
        const bool is_ctx=op==Op::eglDestroyContext;
        if (pending.contains(a[1]) || !(is_ctx?contexts.contains(a[1]):surfaces.contains(a[1])))
            return bad(is_ctx?EGL_BAD_CONTEXT:EGL_BAD_SURFACE);
        pending.insert(a[1]);
        releaseUnused();
        return EGL_TRUE;
    }
    case Op::eglSwapInterval: return boolean(eglSwapInterval(display,a[1]));
    case Op::eglSwapBuffers:
    case Op::eglSurfaceAttrib:
    case Op::eglBindTexImage:
    case Op::eglReleaseTexImage: {
        if (!surfaces.contains(a[1])) return bad(EGL_BAD_SURFACE);
        const auto surface=surfaces.at(a[1]).native;
        if (op==Op::eglSurfaceAttrib) return boolean(eglSurfaceAttrib(display,surface,a[2],a[3]));
        if (op==Op::eglBindTexImage) return boolean(eglBindTexImage(display,surface,a[2]));
        if (op==Op::eglReleaseTexImage) return boolean(eglReleaseTexImage(display,surface,a[2]));
        const auto begin=std::chrono::steady_clock::now();
        if (!eglSwapBuffers(display,surface)) return failed();
        stats.lastSwapUs=std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now()-begin).count();
        ++stats.swaps;
        if (presented) presented();
        return EGL_TRUE;
    }
    default: throw std::invalid_argument("unknown EGL operation");
    }
}
}
