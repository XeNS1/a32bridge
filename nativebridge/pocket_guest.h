// Included only in the ARM32 agent. The NDK struct and every callback
// pointer in it belong to the guest, including the memory freed after save.
#include <android/native_activity.h>
#include <errno.h>
extern void activity_info(struct NbActivityInfo*,ANativeActivity*);
extern void activity_restore(void*,uint32_t);
extern void activity_save(const void*,uint32_t);
extern void activity_rect(ARect*);
#define NB_TRAP(name,tag) __asm__(".arm\n.type " #name ",%function\n" #name ":\nsvc #" STR(tag) "\nbx lr\n")
NB_TRAP(activity_info,NB_ACTIVITY_INFO);
NB_TRAP(activity_restore,NB_ACTIVITY_RESTORE);
NB_TRAP(activity_save,NB_ACTIVITY_SAVE);
NB_TRAP(activity_rect,NB_ACTIVITY_RECT);
#undef NB_TRAP

static int pocket_activity(JNIEnv* env,const struct NbRequest* req) {
    static ANativeActivity a;
    static ANativeActivityCallbacks cb;
    static struct NbActivityInfo info;
    const uint32_t event=req->args[0];
    const int value=req->args[1];
    if (event==NBA_CREATE) {
        ANativeActivity_createFunc* create=(ANativeActivity_createFunc*)own_symbol(NB_PE,"ANativeActivity_onCreate");
        if (!create || a.clazz || !req->owner) return 0;
        activity_info(&info,&a);
        if (info.size>NB_ACTIVITY_LIMIT) return 0;
        void* saved=info.size?malloc(info.size):NULL;
        if (info.size && !saved) return 0;
        if (saved) activity_restore(saved,info.size);
        memset(&cb,0,sizeof cb);
        a=(ANativeActivity){.callbacks=&cb,.vm=vm,.env=env,
            .clazz=(*env)->NewGlobalRef(env,(jobject)(uintptr_t)req->owner),
            .internalDataPath=info.internal,.externalDataPath=info.external[0]?info.external:NULL,
            .sdkVersion=info.sdk,.assetManager=(AAssetManager*)0x65000003u,
            .obbPath=info.obb[0]?info.obb:NULL};
        if (a.clazz) create(&a,saved,info.size);
        free(saved);
        return a.clazz!=NULL;
    }
    if (!a.clazz) return 0;
    ANativeWindow* window=(ANativeWindow*)(uintptr_t)value;
    AInputQueue* queue=(AInputQueue*)(uintptr_t)value;
#define DISPATCH(ev,field,...) case ev: if (cb.field) cb.field(&a,##__VA_ARGS__); break
    switch (event) {
    DISPATCH(NBA_START,onStart);
    DISPATCH(NBA_RESUME,onResume);
    DISPATCH(NBA_PAUSE,onPause);
    DISPATCH(NBA_STOP,onStop);
    DISPATCH(NBA_CONFIG,onConfigurationChanged);
    DISPATCH(NBA_MEMORY,onLowMemory);
    DISPATCH(NBA_FOCUS,onWindowFocusChanged,value);
    DISPATCH(NBA_WINDOW,onNativeWindowCreated,window);
    DISPATCH(NBA_RESIZE,onNativeWindowResized,window);
    DISPATCH(NBA_REDRAW,onNativeWindowRedrawNeeded,window);
    DISPATCH(NBA_WINDOW_LOST,onNativeWindowDestroyed,window);
    DISPATCH(NBA_INPUT,onInputQueueCreated,queue);
    DISPATCH(NBA_INPUT_LOST,onInputQueueDestroyed,queue);
    case NBA_RECT: {
        ARect r;
        activity_rect(&r);
        if (cb.onContentRectChanged) cb.onContentRectChanged(&a,&r);
        break;
    }
    case NBA_SAVE: {
        size_t size=0;
        void* bytes=cb.onSaveInstanceState?cb.onSaveInstanceState(&a,&size):NULL;
        const int valid=size<=NB_ACTIVITY_LIMIT && (bytes || !size);
        if (valid && size) activity_save(bytes,size);
        free(bytes);
        if (!valid) return 0;
        break;
    }
    case NBA_DESTROY:
        if (cb.onDestroy) cb.onDestroy(&a);
        (*env)->DeleteGlobalRef(env,a.clazz);
        a.clazz=NULL;
        break;
    default:return 0;
    }
#undef DISPATCH
    return 1;
}
