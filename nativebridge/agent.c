// ARMv7 executable. Android's actual 32-bit dynamic linker owns all
// dependencies, initializers, TLS, symbol resolution and unload operations.
#include "protocol.h"
#include "sdl_main.h"
#define STR_(a) #a
#define STR(a) STR_(a)
extern void next_command(struct NbRequest*);
extern void return_reply(const struct NbReply*);
__asm__(".arm\n.type next_command,%function\nnext_command:\nsvc #" STR(NB_READ) "\nbx lr\n"
        ".type return_reply,%function\nreturn_reply:\nsvc #" STR(NB_RETURN) "\nbx lr\n");

static void* handles[NB_COUNT];

static void* own_symbol(uint32_t slot,const char* name) {
    void* entry=dlsym(handles[slot],name);
    Dl_info info;
    if (!entry || !dladdr(entry,&info) || !info.dli_fname) return NULL;
    const char* slash=strrchr(info.dli_fname,'/');
    return !strcmp(slash?slash+1:info.dli_fname,nb_names[slot])?entry:NULL;
}
#include "pocket_guest.h"

static int process(const struct NbRequest* request,struct NbReply* result) {
    const uint32_t slot=request->slot;
    if (slot>=NB_COUNT) return 0;
    if (request->op==NB_OPEN) {
        if (handles[slot]) return 0;
        void* library=dlopen(nb_names[slot],RTLD_NOW|RTLD_LOCAL);
        if (!library) return 0;
        handles[slot]=library;
        if (slot==NB_SDL) sdl=library;
        if (slot==NB_ENGINE) engine=library;
        result->value=own_symbol(slot,"JNI_OnLoad")!=NULL;
        return 1;
    }
    if (!handles[slot]) return 0;
    if (request->op==NB_CLOSE) {
        if (dlclose(handles[slot])) return 0;
        handles[slot]=NULL;
        if (slot==NB_SDL) sdl=NULL;
        if (slot==NB_ENGINE) engine=NULL;
        return 1;
    }
    if (request->op==NB_ONLOAD) {
        OnLoad entry=(OnLoad)own_symbol(slot,"JNI_OnLoad");
        if (!entry) return 0;
        result->value=(uint32_t)entry(vm,NULL);
        return 1;
    }
    if (slot==NB_PE && request->op==NB_PUMP) {
        // The agent is one virtual thread. Waiting here gives app-glue and
        // other guest threads the CPU until the next host lifecycle event.
        return usleep(6000)==0 || errno==EINTR;
    }
    JNIEnv* env=NULL;
    if ((*vm)->GetEnv(vm,(void**)&env,JNI_VERSION_1_6)!=JNI_OK) return 0;
    if (slot==NB_PE && request->op==NB_ACTIVITY) return pocket_activity(env,request);
    if (slot==NB_PE && request->op==NB_STORE_INIT) {
        typedef void (*Callback)(JNIEnv*,jobject,jlong,jboolean);
        Callback init=(Callback)own_symbol(slot,NB_STORE_SYMBOL);
        if (!init || !request->owner || !request->args[0] || request->args[1]>1) return 0;
        const uint32_t high=request->args[2];
        if (high && (high!=UINT32_MAX || request->args[0]<=INT32_MAX)) return 0;
        const jlong cookie=(jlong)request->args[0]-(high?INT64_C(4294967296):0);
        init(env,(jobject)(uintptr_t)request->owner,cookie,(jboolean)request->args[1]);
        return 1;
    }
    if (slot==NB_PE && request->op==NB_PE_TEXT) {
        typedef void (*Text)(JNIEnv*,jobject,jstring);
        Text callback=(Text)own_symbol(slot,NB_PE_TEXT_SYMBOL);
        if (!callback || !request->owner || !request->args[0]) return 0;
        callback(env,(jobject)(uintptr_t)request->owner,(jstring)(uintptr_t)request->args[0]);
        return 1;
    }
    if (slot==NB_PE && request->op==NB_PE_METHOD) {
        if (request->args[0]>=PE_METHODS || !request->owner) return 0;
        typedef void (*Method)(JNIEnv*,jobject);
        Method call=(Method)own_symbol(slot,pe_methods[request->args[0]]);
        if (!call) return 0;
        call(env,(jobject)(uintptr_t)request->owner);
        return 1;
    }
    const jclass owner=(jclass)(uintptr_t)request->owner;
    if (request->op==NB_MIX && slot==NB_CHECK) {
        typedef jint (*Mix)(JNIEnv*,jclass,jint,jint);
        Mix mix=(Mix)own_symbol(slot,"Java_org_a32bridge_nb_Check_mix");
        if (!mix || !owner) return 0;
        result->value=(uint32_t)mix(env,owner,(jint)request->args[0],(jint)request->args[1]);
        return 1;
    }
    if (request->op==NB_ANSWER && slot==NB_ORIGINAL) {
        typedef jint (*Answer)(JNIEnv*,jclass);
        Answer answer=(Answer)own_symbol(slot,"Java_org_a32bridge_probe_Probe_answer");
        if (!answer || !owner) return 0;
        result->value=(uint32_t)answer(env,owner);
        return 1;
    }
    if (request->op==NB_INIT && slot==NB_MAIN && sdl && engine) {
        if (!own_symbol(slot,"Java_org_libsdl_app_SDLActivity_nativeInit")) return 0;
        result->value=(uint32_t)runSdlMain(env,handles[slot]);
        return result->value==0;
    }
    return 0;
}

int main(int argc,char** argv) {
    if (argc!=2) return 2;
    vm=(JavaVM*)strtoul(argv[1],NULL,10);
    for (;;) {
        struct NbRequest request={0};
        struct NbReply result={0};
        next_command(&request);
        dlerror();
        result.success=process(&request,&result);
        if (!result.success) {
            const char* error=dlerror();
            snprintf(result.error,sizeof result.error,"%s",error?error:"invalid guest library operation");
        }
        return_reply(&result);
    }
}
