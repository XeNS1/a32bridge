// ART opens this DSO in Zygote. Its dependency set is restricted to Bionic and liblog.
// Load the translator only when ART initializes a selected child process.
#include "native_bridge.h"
#include "profile.h"
#include <android/log.h>
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

namespace {
using Callbacks=android::NativeBridgeCallbacks;
using namespace a32bridge::nb;
const Callbacks* runtime=nullptr;
const Callbacks* current() noexcept {
    return __atomic_load_n(&runtime,__ATOMIC_ACQUIRE);
}

bool compatible(uint32_t v) { return v>=1 && v<=8; }

bool initialize(const android::NativeBridgeRuntimeCallbacks* host,const char* cache,const char* isa) {
    if (!host || !isa || current()) return false;
    const auto uid=getuid();
    const bool application=uid>=10000 && uid<20000;
    const bool cli=strcmp(isa,"arm64")==0;
    if (cli) {
        if ((!application && uid!=2000) || !getenv("A32BRIDGE_CLI_DIR")) return false;
    } else if (!application || strcmp(isa,"arm") || !cache || cacheOwner(cache)==Package::Unsupported) {
        return false;
    }

    // The system path is fixed. Never search an app directory for host code.
    const char* path=cli?"liba32bridge_runtime.so":"/system/lib64/liba32bridge_runtime.so";
    void* handle=dlopen(path,RTLD_NOW|RTLD_LOCAL);
    if (!handle) {
        __android_log_print(ANDROID_LOG_ERROR,"A32NativeBridge","Cannot load runtime: %s",dlerror());
        return false;
    }
    auto* next=static_cast<const Callbacks*>(dlsym(handle,"A32BridgeRuntimeV8"));
    if (!next || next->version!=8 || !next->isCompatibleWith || !next->isCompatibleWith(8) ||
        !next->initialize || !next->initialize(host,cache,isa)) {
        __android_log_write(ANDROID_LOG_ERROR,"A32NativeBridge","Runtime initialization failed");
        dlclose(handle);
        return false;
    }
    // Successful initialization pins the DSO for this app's JNI pointers.
    __atomic_store_n(&runtime,next,__ATOMIC_RELEASE);
    return true;
}

template<auto field> struct Delegate;
template<class R,class... Args,R (*Callbacks::*field)(Args...)> struct Delegate<field> {
    static R call(Args... args) {
        const auto* api=current();
        if (!api) return R();
        return (api->*field)(args...);
    }
};

int unload(void* lib) {
    const auto* api=current();
    return api?api->unloadLibrary(lib):-1;
}
const char* lastError() {
    const auto* api=current();
    return api?api->getError():"Native Bridge not initialized";
}
}

#define FORWARD(name) Delegate<&Callbacks::name>::call
extern "C" {
__attribute__((visibility("default"))) Callbacks NativeBridgeItf{
    8, initialize, FORWARD(loadLibrary), FORWARD(getTrampoline), FORWARD(isSupported),
    FORWARD(getAppEnv), compatible, FORWARD(getSignalHandler), unload, lastError,
    FORWARD(isPathSupported), FORWARD(unused_initAnonymousNamespace), FORWARD(createNamespace),
    FORWARD(linkNamespaces), FORWARD(loadLibraryExt), FORWARD(getVendorNamespace),
    FORWARD(getExportedNamespace), FORWARD(preZygoteFork), FORWARD(getTrampolineWithJNICallType),
    FORWARD(getTrampolineForFunctionPointer), FORWARD(isNativeBridgeFunctionPointer)
};
}
#undef FORWARD
