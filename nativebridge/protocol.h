#pragma once
#include <stdint.h>

// The messages contain guest integers and bounded strings only. Neither
// linker handles nor host JNI pointers cross the address-space boundary.
enum NbOperation { NB_OPEN=1, NB_CLOSE, NB_ONLOAD, NB_INIT, NB_MIX, NB_ANSWER, NB_ACTIVITY, NB_PE_METHOD, NB_PUMP, NB_STORE_INIT, NB_PE_TEXT };
enum NbActivityEvent {
    NBA_CREATE, NBA_START, NBA_RESUME, NBA_SAVE, NBA_PAUSE, NBA_STOP, NBA_DESTROY,
    NBA_FOCUS, NBA_WINDOW, NBA_RESIZE, NBA_REDRAW, NBA_WINDOW_LOST, NBA_INPUT,
    NBA_INPUT_LOST, NBA_RECT, NBA_CONFIG, NBA_MEMORY
};
#define NB_STORE_SYMBOL "Java_com_mojang_minecraftpe_store_NativeStoreListener_onStoreInitialized"
#define NB_PE_TEXT_SYMBOL "Java_com_mojang_minecraftpe_MainActivity_nativeSetTextboxText"
enum NbPocketMethod { PE_REGISTER, PE_UNREGISTER, PE_STOP, PE_SUSPEND, PE_BACK, PE_ERASE, PE_RETURN, PE_METHODS };
static const char* const pe_methods[PE_METHODS]={
    "Java_com_mojang_minecraftpe_MainActivity_nativeRegisterThis",
    "Java_com_mojang_minecraftpe_MainActivity_nativeUnregisterThis",
    "Java_com_mojang_minecraftpe_MainActivity_nativeStopThis",
    "Java_com_mojang_minecraftpe_MainActivity_nativeSuspend",
    "Java_com_mojang_minecraftpe_MainActivity_nativeBackPressed",
    "Java_com_mojang_minecraftpe_MainActivity_nativeBackSpacePressed",
    "Java_com_mojang_minecraftpe_MainActivity_nativeReturnKeyPressed"
};
struct NbActivityInfo {
    char internal[512],external[512],obb[512];
    int32_t sdk;
    uint32_t size;
};
#define NB_ACTIVITY_INFO 0xa582
#define NB_ACTIVITY_RESTORE 0xa583
#define NB_ACTIVITY_SAVE 0xa584
#define NB_ACTIVITY_RECT 0xa585
#define NB_ACTIVITY_LIMIT (1024u*1024u)

enum NbLibrary { NB_CHECK, NB_ORIGINAL, NB_SDL, NB_FMOD, NB_STUDIO, NB_ENGINE, NB_MAIN, NB_GNUSTL, NB_PE, NB_COUNT };
static const char* const nb_names[NB_COUNT]={
    "liba32nbtest.so","liba32guest_probe.so","libSDL2.so","libfmod.so",
    "libfmodstudio.so","libGameEngine.so","libmain.so","libgnustl_shared.so","libminecraftpe.so"
};
struct NbRequest {
    uint32_t op,slot,owner,args[3];
};
struct NbReply {
    int32_t success;
    uint32_t value;
    char error[192];
};
#define NB_READ 0xa580
#define NB_RETURN 0xa581
