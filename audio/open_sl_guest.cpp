// ARMv7 side of the OpenSL ES player. Each vtable and callback is an ARM32
// object. The Android implementation only ever sees native host-side objects.
#include "open_sl_protocol.h"
#include <SLES/OpenSLES_Android.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define STR_INNER(s) #s
#define STR(s) STR_INNER(s)
extern "C" SLresult slCall(uint32_t op,uint32_t handle=0,uint32_t x=0,uint32_t y=0);
__asm__(".arm\n.hidden slCall\n.type slCall,%function\nslCall:\nsvc #" STR(A32_OPENSL)
        "\nbx lr\n.size slCall, .-slCall\n");
static_assert(sizeof(void*)==4 && sizeof(SLInterfaceID_)==16);
static SLInterfaceID_ identifiers[IdCount];
extern "C" {
const SLInterfaceID SL_IID_OBJECT=&identifiers[ObjId];
const SLInterfaceID SL_IID_ENGINE=&identifiers[EngineId];
const SLInterfaceID SL_IID_PLAY=&identifiers[PlayId];
const SLInterfaceID SL_IID_BUFFERQUEUE=&identifiers[QueueId];
const SLInterfaceID SL_IID_ANDROIDSIMPLEBUFFERQUEUE=&identifiers[SimpleId];
const SLInterfaceID SL_IID_ANDROIDCONFIGURATION=&identifiers[ConfigId];
const SLInterfaceID SL_IID_RECORD=&identifiers[RecordId];
const SLInterfaceID SL_IID_OUTPUTMIX=&identifiers[MixId];
}

namespace {
using Word=uint32_t;
constexpr SLresult invalid=SL_RESULT_PARAMETER_INVALID,unsupported=SL_RESULT_FEATURE_UNSUPPORTED;
constexpr SLresult precondition=SL_RESULT_PRECONDITIONS_VIOLATED;
Word addr(const void* p) { return reinterpret_cast<Word>(p); }
__attribute__((constructor)) void loadIds() { slCall(SlIds,0,addr(identifiers)); }

Word indexOf(SLInterfaceID id) {
    if (id) for (Word i=0;i<IdCount;++i)
        if (id==&identifiers[i] || !memcmp(id,&identifiers[i],sizeof(*id))) return i;
    return IdCount;
}
struct Object;
template<class T> struct Interface {
    const T* table;
    Object* owner;
};
template<class T> Object* object(const T* const* self) {
    return reinterpret_cast<const Interface<T>*>(self)->owner;
}
struct Object {
    Interface<SLObjectItf_> base;
    Interface<SLEngineItf_> engine;
    Interface<SLPlayItf_> play;
    Interface<SLAndroidConfigurationItf_> config;
    Interface<SLAndroidSimpleBufferQueueItf_> simple;
    Interface<SLBufferQueueItf_> queue;
    Word handle;
    pthread_mutex_t mutex;
    pthread_cond_t wake;
    pthread_t worker;
    bool running,stop,releaseOnExit,playing,queued;
    slAndroidSimpleBufferQueueCallback simpleCallback;
    slBufferQueueCallback callback;
    void* context;
    Word delivered;
};
struct Lock {
    Object* obj;
    explicit Lock(Object* o):obj(o) { pthread_mutex_lock(&obj->mutex); }
    ~Lock() { pthread_mutex_unlock(&obj->mutex); }
};
template<class... Args> SLresult unavailable(Args...) { return unsupported; }
template<class T> SLresult invoke(const T* const* self,Word op,Word x=0,Word y=0) {
    return slCall(op,object(self)->handle,x,y);
}
template<class T> SLresult readWord(const T* const* self,Word op,SLuint32* out) {
    return out?invoke(self,op,addr(out)):invalid;
}
SLresult create(SLObjectItf* out,Word op,Word parent,A32SlRequest& request,Word count,
                const SLInterfaceID* list,const SLboolean* required);

void release(Object* obj) {
    slCall(SlDestroy,obj->handle);
    pthread_cond_destroy(&obj->wake);
    pthread_mutex_destroy(&obj->mutex);
    free(obj);
}
// The hardware queue index advances once per *consumed* buffer. No host
// callback enters the translator, and an underrun never generates extra
// notifications. The worker sleeps on a condition when paused or drained.
void* notify(void* context) {
    Object* obj=static_cast<Object*>(context);
    pthread_mutex_lock(&obj->mutex);
    while (!obj->stop) {
        if (!obj->playing || !obj->queued || (!obj->simpleCallback && !obj->callback)) {
            pthread_cond_wait(&obj->wake,&obj->mutex);
            continue;
        }
        SLAndroidSimpleBufferQueueState state{};
        const auto status=slCall(SlQueueState,obj->handle,addr(&state));
        if (status) {
            obj->playing=false;
            continue;
        }
        if (obj->delivered!=state.index) {
            const auto simple=obj->simpleCallback;
            const auto callback=obj->callback;
            void* user=obj->context;
            ++obj->delivered;
            pthread_mutex_unlock(&obj->mutex);
            if (simple) simple(&obj->simple.table,user);
            else callback(&obj->queue.table,user);
            pthread_mutex_lock(&obj->mutex);
            continue;
        }
        if (!state.count) { obj->queued=false;continue; }
        pthread_mutex_unlock(&obj->mutex);
        usleep(2000);
        pthread_mutex_lock(&obj->mutex);
    }
    const bool last=obj->releaseOnExit;
    pthread_mutex_unlock(&obj->mutex);
    if (last) release(obj);
    return nullptr;
}
void destroy(SLObjectItf self) {
    Object* obj=object(self);
    {
        Lock lock(obj);
        obj->stop=true;
        if (obj->running && pthread_equal(obj->worker,pthread_self())) {
            obj->releaseOnExit=true;
            pthread_detach(obj->worker);
            return;
        }
        pthread_cond_signal(&obj->wake);
    }
    if (obj->running) pthread_join(obj->worker,nullptr);
    release(obj);
}
SLresult listen(Object* obj,slAndroidSimpleBufferQueueCallback simple,slBufferQueueCallback standard,void* user) {
    Lock lock(obj);
    if (obj->stop || obj->playing) return precondition;
    SLAndroidSimpleBufferQueueState state{};
    const auto result=slCall(SlQueueState,obj->handle,addr(&state));
    if (result) return result;
    if ((simple || standard) && !obj->running) {
        if (pthread_create(&obj->worker,nullptr,notify,obj)) return SL_RESULT_RESOURCE_ERROR;
        obj->running=true;
    }
    obj->delivered=state.index;
    obj->simpleCallback=simple;
    obj->callback=standard;
    obj->context=user;
    return SL_RESULT_SUCCESS;
}
template<class T> SLresult enqueue(const T* const* self,const void* data,SLuint32 size) {
    auto obj=object(self);
    Lock lock(obj);
    const auto status=invoke(self,SlEnqueue,addr(data),size);
    if (!status && !obj->queued) {
        obj->queued=true;
        pthread_cond_signal(&obj->wake);
    }
    return status;
}
template<class T> SLresult clear(const T* const* self) {
    auto obj=object(self);
    Lock lock(obj);
    const auto status=invoke(self,SlClear);
    if (status) return status;
    obj->queued=false;
    SLAndroidSimpleBufferQueueState state{};
    const auto sync=invoke(self,SlQueueState,addr(&state));
    if (!sync) obj->delivered=state.index;
    return sync;
}
template<class T,class State> SLresult queueState(const T* const* self,State* out) {
    static_assert(sizeof(State)==sizeof(SLAndroidSimpleBufferQueueState));
    return out?invoke(self,SlQueueState,addr(out)):invalid;
}
const SLAndroidSimpleBufferQueueItf_ simpleTable{enqueue,clear,queueState,
    [](SLAndroidSimpleBufferQueueItf self,slAndroidSimpleBufferQueueCallback cb,void* context) {
        return listen(object(self),cb,nullptr,context);
    }};
const SLBufferQueueItf_ queueTable{enqueue,clear,queueState,
    [](SLBufferQueueItf self,slBufferQueueCallback cb,void* context) {
        return listen(object(self),nullptr,cb,context);
    }};

SLresult setPlay(SLPlayItf self,SLuint32 state) {
    auto obj=object(self);
    Lock lock(obj);
    const auto status=invoke(self,SlSetPlay,state);
    if (!status) {
        obj->playing=state==SL_PLAYSTATE_PLAYING;
        if (obj->playing) pthread_cond_signal(&obj->wake);
    }
    return status;
}
const SLPlayItf_ playTable{setPlay,
    [](SLPlayItf self,SLuint32* p){return readWord(self,SlGetPlay,p);},
    [](SLPlayItf self,SLuint32* p){return readWord(self,SlDuration,p);},
    [](SLPlayItf self,SLuint32* p){return readWord(self,SlPosition,p);},
    unavailable,unavailable,unavailable,
    [](SLPlayItf self,SLuint32 x){return invoke(self,SlSetMarker,x);},
    [](SLPlayItf self){return invoke(self,SlClearMarker);},
    [](SLPlayItf self,SLuint32* p){return readWord(self,SlGetMarker,p);},
    [](SLPlayItf self,SLuint32 x){return invoke(self,SlSetPeriod,x);},
    [](SLPlayItf self,SLuint32* p){return readWord(self,SlGetPeriod,p);}
};
Word keyFor(const SLchar* name) {
    const auto key=reinterpret_cast<const char*>(name);
    if (!strcmp(key,"androidPlaybackStreamType")) return StreamKey;
    if (!strcmp(key,"androidPerformanceMode")) return PerformanceKey;
    return 0;
}
SLresult setConfig(SLAndroidConfigurationItf self,const SLchar* key,const void* value,SLuint32 size) {
    if (!key || !value || size!=sizeof(Word)) return invalid;
    Word data;
    memcpy(&data,value,sizeof(data));
    return invoke(self,SlSetConfig,keyFor(key),data);
}
SLresult getConfig(SLAndroidConfigurationItf self,const SLchar* key,SLuint32* size,void* value) {
    if (!key || !size) return invalid;
    Word result;
    if (auto status=invoke(self,SlGetConfig,keyFor(key),addr(&result))) return status;
    const auto capacity=*size;
    *size=sizeof(result);
    if (value) {
        if (capacity<sizeof(result)) return SL_RESULT_BUFFER_INSUFFICIENT;
        memcpy(value,&result,sizeof(result));
    }
    return SL_RESULT_SUCCESS;
}
const SLAndroidConfigurationItf_ configTable{setConfig,getConfig,unavailable,unavailable};

SLresult getInterface(SLObjectItf self,SLInterfaceID id,void* out) {
    if (!id || !out) return invalid;
    auto obj=object(self);
    Word which=indexOf(id);
    const void* result;
    switch (which) {
    case ObjId:result=&obj->base.table;break;
    case EngineId:result=&obj->engine.table;break;
    case PlayId:result=&obj->play.table;break;
    case ConfigId:result=&obj->config.table;break;
    case SimpleId:result=&obj->simple.table;break;
    case QueueId:result=&obj->queue.table;which=SimpleId;break;
    default:return unsupported;
    }
    if (auto status=invoke(self,SlGetInterface,which)) return status;
    memcpy(out,&result,sizeof result);
    return SL_RESULT_SUCCESS;
}
const SLObjectItf_ baseTable{
    [](SLObjectItf self,SLboolean async){return async?unsupported:invoke(self,SlRealize);},
    [](SLObjectItf self,SLboolean async){return async?unsupported:invoke(self,SlResume);},
    [](SLObjectItf self,SLuint32* p){return readWord(self,SlGetState,p);},
    getInterface,unavailable,[](SLObjectItf self){invoke(self,SlAbort);},destroy,
    [](SLObjectItf self,SLint32 priority,SLboolean preempt){return invoke(self,SlSetPriority,priority,preempt);},
    [](SLObjectItf self,SLint32* priority,SLboolean* preempt){
        return priority && preempt?invoke(self,SlGetPriority,addr(priority),addr(preempt)):invalid;
    },unavailable
};

SLresult outputMix(SLEngineItf self,SLObjectItf* out,SLuint32 n,const SLInterfaceID* ids,const SLboolean* required) {
    A32SlRequest req{};
    return create(out,SlMix,object(self)->handle,req,n,ids,required);
}
SLresult player(SLEngineItf self,SLObjectItf* out,SLDataSource* source,SLDataSink* sink,
                SLuint32 n,const SLInterfaceID* ids,const SLboolean* required) {
    if (!source || !sink || !source->pLocator || !source->pFormat || !sink->pLocator) return invalid;
    const auto locator=static_cast<const SLDataLocator_AndroidSimpleBufferQueue*>(source->pLocator);
    const auto mix=static_cast<const SLDataLocator_OutputMix*>(sink->pLocator);
    const auto pcm=static_cast<const SLDataFormat_PCM*>(source->pFormat);
    if ((locator->locatorType!=SL_DATALOCATOR_ANDROIDSIMPLEBUFFERQUEUE &&
         locator->locatorType!=SL_DATALOCATOR_BUFFERQUEUE) ||
        mix->locatorType!=SL_DATALOCATOR_OUTPUTMIX || pcm->formatType!=SL_DATAFORMAT_PCM)
        return SL_RESULT_CONTENT_UNSUPPORTED;
    if (!mix->outputMix || sink->pFormat) return invalid;
    A32SlRequest req{};
    req.mix=object(mix->outputMix)->handle;
    req.buffers=locator->numBuffers;
    req.channels=pcm->numChannels;
    req.sampleRate=pcm->samplesPerSec;
    req.bits=pcm->bitsPerSample;
    req.container=pcm->containerSize;
    req.mask=pcm->channelMask;
    req.endian=pcm->endianness;
    return create(out,SlPlayer,object(self)->handle,req,n,ids,required);
}
SLresult query(Word kind,SLuint32* count,Word index,SLInterfaceID* iid) {
    static const Word engine[]={ObjId,EngineId};
    static const Word player[]={ObjId,PlayId,QueueId,SimpleId,ConfigId};
    static const Word mix[]={ObjId};
    const Word* entries=nullptr;
    Word size;
    switch (kind) {
    case SL_OBJECTID_ENGINE:entries=engine;size=sizeof(engine)/sizeof(Word);break;
    case SL_OBJECTID_AUDIOPLAYER:entries=player;size=sizeof(player)/sizeof(Word);break;
    case SL_OBJECTID_OUTPUTMIX:entries=mix;size=sizeof(mix)/sizeof(Word);break;
    default:return unsupported;
    }
    if (count) *count=size;
    else if (iid && index<size) *iid=&identifiers[entries[index]];
    else return invalid;
    return SL_RESULT_SUCCESS;
}
const SLEngineItf_ engineTable{
    unavailable,unavailable,player,unavailable,unavailable,unavailable,unavailable,outputMix,
    unavailable,unavailable,
    [](SLEngineItf,SLuint32 id,SLuint32* size){return query(id,size,0,nullptr);},
    [](SLEngineItf,SLuint32 id,SLuint32 index,SLInterfaceID* out){return query(id,nullptr,index,out);},
    unavailable,unavailable,unavailable
};

SLresult create(SLObjectItf* out,Word op,Word parent,A32SlRequest& request,Word count,
                const SLInterfaceID* list,const SLboolean* required) {
    if (!out || (count && (!list || !required)) || count>32) return invalid;
    *out=nullptr;
    for (Word i=0;i<count;++i) {
        if (!list[i]) return invalid;
        auto id=indexOf(list[i]);
        if (id==QueueId) id=SimpleId;
        if (id==ObjId) continue;
        if (id>=IdCount) {
            if (required[i]) return unsupported;
            continue;
        }
        request.requested|=1u<<id;
        if (required[i]) request.required|=1u<<id;
    }
    auto obj=static_cast<Object*>(calloc(1,sizeof(Object)));
    if (!obj) return SL_RESULT_MEMORY_FAILURE;
    if (pthread_mutex_init(&obj->mutex,nullptr)) { free(obj);return SL_RESULT_RESOURCE_ERROR; }
    if (pthread_cond_init(&obj->wake,nullptr)) {
        pthread_mutex_destroy(&obj->mutex);
        free(obj);
        return SL_RESULT_RESOURCE_ERROR;
    }
    const auto status=slCall(op,parent,addr(&request),addr(&obj->handle));
    if (status) {
        pthread_cond_destroy(&obj->wake);
        pthread_mutex_destroy(&obj->mutex);
        free(obj);
        return status;
    }
    obj->base={&baseTable,obj};
    obj->engine={&engineTable,obj};
    obj->config={&configTable,obj};
    obj->play={&playTable,obj};
    obj->queue={&queueTable,obj};
    obj->simple={&simpleTable,obj};
    *out=&obj->base.table;
    return SL_RESULT_SUCCESS;
}
}

extern "C" SLresult slCreateEngine(SLObjectItf* out,SLuint32 numOptions,const SLEngineOption* options,
                                   SLuint32 n,const SLInterfaceID* list,const SLboolean* required) {
    if (numOptions>2 || (numOptions && !options)) return invalid;
    A32SlRequest request{};
    request.numOptions=numOptions;
    for (Word i=0;i<numOptions;++i) {
        request.options[i*2]=options[i].feature;
        request.options[i*2+1]=options[i].data;
    }
    return create(out,SlEngine,0,request,n,list,required);
}
extern "C" SLresult slQueryNumSupportedEngineInterfaces(SLuint32* count) {
    return query(SL_OBJECTID_ENGINE,count,0,nullptr);
}
extern "C" SLresult slQuerySupportedEngineInterfaces(SLuint32 index,SLInterfaceID* out) {
    return query(SL_OBJECTID_ENGINE,nullptr,index,out);
}
