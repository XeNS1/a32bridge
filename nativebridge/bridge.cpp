// Native Bridge v8. All guest state is created after ART has selected the
// app class loader. No guest code, threads or JIT allocation at library load.
#include "native_bridge.h"
#include "runtime.h"
#include "pocket.h"
#include "profile.h"
#include <array>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <limits.h>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

namespace android {
struct native_bridge_namespace_t {
    a32bridge::nb::Directory root;
    std::uint32_t imports=0;
};
}
namespace a32bridge::nb {
namespace {
using Namespace=android::native_bridge_namespace_t;
using graphics::require;
using namespace std::literals;
struct Library { unsigned refs=0; bool onLoad=false; };
struct State {
    std::mutex lock;
    std::mutex execution;
    Package owner=Package::Unsupported;
    std::optional<Directory> cli;
    std::optional<Namespace> app;
    Namespace system{{"",Package::Unsupported},{}};
    std::array<Library,NB_COUNT> handles{};
    std::unique_ptr<Runtime> runtime;
    std::atomic<bool> initialized=false;
};
State& state() {
    static State instance;
    return instance;
}
thread_local char error[512]="no error";
bool fail(const char* why) noexcept {
    snprintf(error,sizeof error,"%s",why);
    return false;
}
template<class T,class Fn> T checked(T fallback,Fn fn) noexcept {
    try { return fn(); }
    catch (const std::exception& e) { fail(e.what()); }
    catch (...) { fail("Native Bridge exception"); }
    return fallback;
}
bool appUid() { return getuid()>=10000 && getuid()<20000; }
std::string canonical(const std::string& path) {
    char real[PATH_MAX];
    if (!path.empty() && path[0]=='/' && realpath(path.c_str(),real)) return real;
    return {};
}
std::optional<Directory> directory(const char* paths) {
    auto& s=state();
    if (!s.initialized.load() || !paths || !*paths) return {};
    std::string_view list=paths;
    while (!list.empty()) {
        const auto split=list.find(':');
        const auto path=list.substr(0,split);
        if (s.cli) {
            if (path==s.cli->path) return s.cli;
        } else if (appUid() && s.owner!=Package::Unsupported && libraryOwner(path)==s.owner &&
                   canonical(std::string(path))==path) {
            return Directory{std::string(path),s.owner};
        }
        if (split==list.npos) break;
        list.remove_prefix(split+1);
    }
    return {};
}
bool initialize(const android::NativeBridgeRuntimeCallbacks* callbacks,const char* cache,const char* isa) {
    return checked(false,[&]{
        require(callbacks && isa,"Missing ART initialization parameters");
        auto& s=state();
        std::lock_guard guard(s.lock);
        if (s.initialized.load()) return true;
        if (std::string_view(isa)=="arm64") {
            const auto root=getenv("A32BRIDGE_CLI_DIR");
            require(root && root[0]=='/' && !strchr(root,':'),"Expected an isolated CLI directory");
            auto path=canonical(root);
            require(!path.empty() && path==root,"Invalid CLI directory");
            const bool game=access((path+"/libGameEngine.so").c_str(),F_OK)==0;
            const bool pe=access((path+"/libminecraftpe.so").c_str(),F_OK)==0;
            require(!(game && pe),"Ambiguous game directory");
            require(appUid() || (!game && !pe && getuid()==2000),"Game libraries require an ordinary application UID");
            s.cli.emplace(Directory{std::move(path),pe?Package::Pocket:game?Package::Game:Package::Check});
        } else {
            require(std::string_view(isa)=="arm" && appUid() && cache,"Unsupported ISA or process");
            s.owner=cacheOwner(cache);
            require(s.owner!=Package::Unsupported,"Unexpected code cache owner");
        }
        s.initialized.store(true);
        log("initialize isa=%s uid=%u",isa,getuid());
        return true;
    });
}
bool pathSupported(const char* paths) {
    return checked(false,[&]{ return directory(paths).has_value(); });
}
Word slotOf(const Directory& dir,std::string_view path) {
    for (Word i=0;i<NB_COUNT;++i) {
        if (!dir.permits(i)) continue;
        const auto absolute=dir.path+"/"+nb_names[i];
        if ((path==absolute || path==nb_names[i]) && canonical(absolute)==absolute) return i;
    }
    return NB_COUNT;
}
bool supported(const char* name) {
    return checked(false,[&]{
        if (!name || name[0]!='/') return false;
        const std::string path=name;
        auto dir=directory(path.substr(0,path.rfind('/')).c_str());
        return dir && slotOf(*dir,path)!=NB_COUNT;
    });
}
Namespace* createNamespace(const char* name,const char* ld,const char* paths,uint64_t,
                           const char*,Namespace* parent) {
    return checked<Namespace*>(nullptr,[&]() -> Namespace* {
        auto& s=state();
        auto dir=directory(paths);
        require(dir && name && *name && (!ld || !*ld),"Unsupported class loader path");
        std::lock_guard guard(s.lock);
        require(!parent || parent==&s.system,"Unsupported parent namespace");
        // One guest linker namespace per application process. Never merge
        // search paths belonging to different application class loaders.
        require(!s.app,"Guest namespace already exists");
        s.app.emplace(Namespace{*dir,{}});
        log("class loader namespace %s",name);
        return &*s.app;
    });
}
// The agent and the check fixture use the first three system libraries.
// The game also needs all Android adapters, including GLES3 via libEGL.
constexpr std::array<std::string_view,12> publicLibraries{
    "libc.so","libdl.so","libm.so","libstdc++.so","libandroid.so","liblog.so",
    "libEGL.so","libGLESv1_CM.so","libGLESv2.so","libGLESv3.so","libOpenSLES.so","libz.so"
};
constexpr Word requiredLibraries(Package package) {
    const auto count=package==Package::Pocket?publicLibraries.size():package==Package::Game?11:3;
    return (Word{1}<<count)-1;
}
bool linkNamespaces(Namespace* from,Namespace* to,const char* libs) {
    return checked(false,[&]{
        auto& s=state();
        std::lock_guard guard(s.lock);
        require(s.app && from==&*s.app && (!to || to==&s.system) && libs && *libs,
                "Unsupported guest namespace link");
        // Select only these public libraries. Bionic's private guest linker
        // config resolves them from the bridge bundle and ARM32 system DSOs.
        std::string_view names=libs;
        while (!names.empty()) {
            auto sep=names.find(':');
            auto lib=names.substr(0,sep);
            for (std::size_t index=0;index<publicLibraries.size();++index)
                if (lib==publicLibraries[index]) from->imports|=Word{1}<<index;
            if (sep==names.npos) break;
            names.remove_prefix(sep+1);
        }
        return true;
    });
}
Namespace* exported(const char* name) {
    if (!state().initialized.load() || !name) return nullptr;
    return name=="system"sv || name=="default"sv?&state().system:nullptr;
}

std::unique_lock<std::mutex> acquireExecutor() {
    std::unique_lock lock(state().execution,std::try_to_lock);
    require(lock.owns_lock(),"Guest executor busy");
    return lock;
}
void* load(const char* path,int flags,Namespace* ns) {
    return checked<void*>(nullptr,[&]() -> void* {
        require(path && (flags&(RTLD_NOW|RTLD_LAZY)) && !(flags&RTLD_GLOBAL),"Invalid native library request");
        auto& s=state();
        auto executor=acquireExecutor();
        std::lock_guard guard(s.lock);
        require(s.initialized.load(),"Native Bridge is not initialized");
        if (!ns && !s.app && supported(path)) {
            const std::string full=path;
            // The legacy loadLibrary API has no namespace linkage callback.
            auto dir=*directory(full.substr(0,full.rfind('/')).c_str());
            s.app.emplace(Namespace{dir,requiredLibraries(dir.package)});
        }
        require(s.app && (!ns || ns==&*s.app),"Unknown guest namespace");
        const auto required=requiredLibraries(s.app->root.package);
        if ((s.app->imports&required)!=required) {
            for (std::size_t i=0;i<publicLibraries.size();++i)
                if ((required&~s.app->imports)&(Word{1}<<i))
                    throw std::runtime_error("Missing public library link: "+std::string(publicLibraries[i]));
        }
        const auto index=slotOf(s.app->root,path);
        require(index<NB_COUNT,"Unexpected guest library");
        auto& handle=s.handles[index];
        if (!s.runtime) s.runtime=std::make_unique<Runtime>(s.app->root);
        if (!handle.refs) handle.onLoad=s.runtime->request(NB_OPEN,index)!=0;
        ++handle.refs;
        return &handle;
    });
}
void* loadSimple(const char* path,int flags) { return load(path,flags,nullptr); }
Word slotFor(void* ptr) {
    auto& handles=state().handles;
    for (Word i=0;i<NB_COUNT;++i) if (&handles[i]==ptr && handles[i].refs) return i;
    return NB_COUNT;
}
int unload(void* ptr) {
    return checked(-1,[&]{
        auto& s=state();
        auto executor=acquireExecutor();
        std::lock_guard guard(s.lock);
        auto slot=slotFor(ptr);
        require(slot<NB_COUNT,"Unknown guest handle");
        auto& h=s.handles[slot];
        if (h.refs==1) s.runtime->request(NB_CLOSE,slot);
        --h.refs;
        return 0;
    });
}
Word invoke(Word op,Word slot,JNIEnv* env,jclass owner=nullptr,Word left=0,Word right=0) {
    auto executor=acquireExecutor();
    auto& s=state();
    require(s.runtime && s.handles[slot].refs,"Library no longer loaded");
    return s.runtime->request(op,slot,env,owner,left,right);
}
template<Word Slot> jint onLoad(JavaVM* vm,void*) {
    JNIEnv* env=nullptr;
    if (!vm || vm->GetEnv(reinterpret_cast<void**>(&env),JNI_VERSION_1_6)!=JNI_OK) return JNI_ERR;
    const auto version=checked<jint>(JNI_ERR,[&]{return static_cast<jint>(invoke(NB_ONLOAD,Slot,env));});
    if (version==JNI_ERR) log("JNI_OnLoad: %s",error);
    return version;
}
void throwJava(JNIEnv* env) {
    if (!env || env->ExceptionCheck()) return;
    if (auto cls=env->FindClass("java/lang/IllegalStateException")) env->ThrowNew(cls,error);
}
jint mix(JNIEnv* env,jclass owner,jint x,jint y) {
    Word value=0;
    if (!checked(false,[&]{value=invoke(NB_MIX,NB_CHECK,env,owner,x,y);return true;})) throwJava(env);
    return static_cast<jint>(value);
}
jint answer(JNIEnv* env,jclass owner) {
    Word value=0;
    if (!checked(false,[&]{value=invoke(NB_ANSWER,NB_ORIGINAL,env,owner);return true;})) throwJava(env);
    return static_cast<jint>(value);
}
void nativeInit(JNIEnv* env,jclass owner) {
    if (!checked(false,[&]{invoke(NB_INIT,NB_MAIN,env,owner);return true;})) throwJava(env);
}

void createPocket(ANativeActivity* activity,void* data,size_t size) {
    if (!checked(false,[&]{
            auto& s=state();
            require(s.runtime && s.runtime->directory().package==Package::Pocket,"Unexpected activity profile");
            startPocket(*s.runtime,s.execution,activity,data,size);
            return true;
        })) {
        log("PE create: %s",error);
        if (activity && !activity->instance && !getenv("A32BRIDGE_CLI_DIR")) ANativeActivity_finish(activity);
    }
}
template<Word Method> void pocketMethod(JNIEnv* env,jobject self) {
    if (!checked(false,[&]{callPocket(env,self,Method);return true;})) throwJava(env);
}
void pocketText(JNIEnv* env,jobject self,jstring text) {
    if (!checked(false,[&]{sendPocketText(env,self,text);return true;})) throwJava(env);
}
void* trampoline(void* handle,const char* name,const char* shorty,uint32_t len,android::JNICallType type) {
    return checked<void*>(nullptr,[&]() -> void* {
        std::lock_guard guard(state().lock);
        const auto slot=slotFor(handle);
        require(slot<NB_COUNT && name && type==android::kJNICallTypeRegular,"Unknown native entry");
        std::string_view method=name;
        if (method=="JNI_OnLoad" && !shorty && !len && state().handles[slot].onLoad) {
            static constexpr auto callbacks=std::array{onLoad<0>,onLoad<1>,onLoad<2>,onLoad<3>,onLoad<4>,onLoad<5>,onLoad<6>,onLoad<NB_GNUSTL>,onLoad<NB_PE>};
            static_assert(callbacks.size()==NB_COUNT);
            return reinterpret_cast<void*>(callbacks[slot]);
        }
        if (slot==NB_PE && method=="ANativeActivity_onCreate" && (!shorty || !*shorty) && !len)
            return reinterpret_cast<void*>(createPocket);
        if (!shorty) { fail("Missing JNI lifecycle symbol"); return nullptr; }
        const std::string_view signature=shorty;
        require(!len || signature.size()==len,"Incorrect shorty length");
        if (slot==NB_PE && method==NB_STORE_SYMBOL && signature=="VJZ")
            return reinterpret_cast<void*>(pocketStoreInitialized);
        if (slot==NB_PE && method==NB_PE_TEXT_SYMBOL && signature=="VL")
            return reinterpret_cast<void*>(pocketText);
        if (slot==NB_PE && signature=="V") {
            static constexpr auto methods=std::array{pocketMethod<PE_REGISTER>,pocketMethod<PE_UNREGISTER>,
                pocketMethod<PE_STOP>,pocketMethod<PE_SUSPEND>,pocketMethod<PE_BACK>,
                pocketMethod<PE_ERASE>,pocketMethod<PE_RETURN>};
            static_assert(methods.size()==PE_METHODS);
            for (Word i=0;i<PE_METHODS;++i)
                if (method==pe_methods[i]) return reinterpret_cast<void*>(methods[i]);
        }
        if (slot==NB_CHECK && method=="Java_org_a32bridge_nb_Check_mix" && signature=="III")
            return reinterpret_cast<void*>(mix);
        if (slot==NB_ORIGINAL && method=="Java_org_a32bridge_probe_Probe_answer" && signature=="I")
            return reinterpret_cast<void*>(answer);
        if (slot==NB_MAIN && method=="Java_org_libsdl_app_SDLActivity_nativeInit" && signature=="V")
            return reinterpret_cast<void*>(nativeInit);
        if (slot==NB_ENGINE && method=="Java_com_telltalegames_telltale_TelltaleActivity_nativeOnPermissionComplete" && signature=="VIZ")
            return reinterpret_cast<void*>(app::Java_com_telltalegames_telltale_TelltaleActivity_nativeOnPermissionComplete);
        if (slot==NB_SDL) {
#define SDL_ENTRY(n,s) if (method=="Java_org_libsdl_app_SDLActivity_" #n && signature==s) \
               return reinterpret_cast<void*>(app::Java_org_libsdl_app_SDLActivity_##n)
            SDL_ENTRY(onNativeSurfaceChanged,"V");
            SDL_ENTRY(onNativeSurfaceDestroyed,"V");
            SDL_ENTRY(nativeResume,"V");
            SDL_ENTRY(nativePause,"V");
            SDL_ENTRY(nativeQuit,"V");
            SDL_ENTRY(nativeLowMemory,"V");
            SDL_ENTRY(onNativeKeyboardFocusLost,"V");
            SDL_ENTRY(nativeFlipBuffers,"V");
            SDL_ENTRY(onNativeResize,"VIII");
            SDL_ENTRY(onNativeKeyDown,"VI");
            SDL_ENTRY(onNativeKeyUp,"VI");
            SDL_ENTRY(onNativeAccel,"VFFF");
            SDL_ENTRY(onNativeTouch,"VIIIFFF");
#undef SDL_ENTRY
        }
        fail("Symbol or JNI signature not provided by this library");
        return nullptr;
    });
}
void* legacy(void* h,const char* name,const char* shorty,uint32_t n) {
    return trampoline(h,name,shorty,n,android::kJNICallTypeRegular);
}
bool compatible(uint32_t version) { return version>=1 && version<=8; }
const char* lastError() { return error; }
const android::NativeBridgeRuntimeValues* environment(const char*) { return nullptr; }
android::NativeBridgeSignalHandlerFn signalHandler(int) { return nullptr; }
Namespace* vendor() { return nullptr; }
bool anonymous(const char*,const char*) { return false; }
void beforeFork() {}
void* registerNative(const void*,const char*,uint32_t,android::JNICallType) {
    fail("Raw function pointer trampolines are unsupported");
    return nullptr;
}
bool bridgePointer(const void*) { return false; }
}
}
extern "C" {
using namespace a32bridge::nb;
__attribute__((visibility("default"))) android::NativeBridgeCallbacks A32BridgeRuntimeV8{
    8,initialize,loadSimple,legacy,supported,environment,compatible,signalHandler,
    unload,lastError,pathSupported,anonymous,createNamespace,linkNamespaces,load,
    vendor,exported,beforeFork,trampoline,registerNative,bridgePointer
};
}
