#include "open_sl.h"
#include "pcm_queue.h"
#include <SLES/OpenSLES_Android.h>
#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstring>
#include <new>

namespace a32bridge::audio {
using Word=OpenSl::Word;
using graphics::Arguments;
namespace {
constexpr Word invalid=SL_RESULT_PARAMETER_INVALID,precondition=SL_RESULT_PRECONDITIONS_VIOLATED;
constexpr Word unsupported=SL_RESULT_FEATURE_UNSUPPORTED;
static_assert(sizeof(SLInterfaceID_)==16 && sizeof(SLuint32)==4);
const SLInterfaceID ids[IdCount]={SL_IID_OBJECT,SL_IID_ENGINE,SL_IID_PLAY,SL_IID_BUFFERQUEUE,
    SL_IID_ANDROIDSIMPLEBUFFERQUEUE,SL_IID_ANDROIDCONFIGURATION,SL_IID_RECORD,SL_IID_OUTPUTMIX};
constexpr Word mask(Word id) { return Word{1}<<id; }
constexpr Word playerIds=mask(PlayId)|mask(SimpleId)|mask(ConfigId);
constexpr Word idMask=mask(IdCount)-1;
constexpr Word maxObjects=16;
const SLchar* configKey(Word key) {
    switch (key) {
    case StreamKey:return SL_ANDROID_KEY_STREAM_TYPE;
    case PerformanceKey:return SL_ANDROID_KEY_PERFORMANCE_MODE;
    default:return nullptr;
    }
}
// OpenSL ES is the ABI used by this application. The 64-bit call deliberately
// targets the matching Android implementation, even on newer API levels.
SLresult createEngine(SLObjectItf* out,Word n,const SLEngineOption* options,Word count,
                      const SLInterfaceID* requested,const SLboolean* required) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    return slCreateEngine(out,n,options,count,requested,required);
#pragma clang diagnostic pop
}
}

struct OpenSl::Object {
    SLObjectItf object=nullptr;
    SLEngineItf engine=nullptr;
    SLPlayItf play=nullptr;
    SLAndroidConfigurationItf config=nullptr;
    SLAndroidSimpleBufferQueueItf queue=nullptr;
    PcmQueue buffers;
    bool playing=false;
    using Clock=std::chrono::steady_clock;
    Clock::time_point lastEnqueue{};
    Word kind,parent,frameBytes=0;
    Object(Word op,Word owner,Word slots):buffers(slots),kind(op),parent(owner) {}
    ~Object() {
        // Android must release its last buffer before the slot vectors die.
        if (object) (*object)->Destroy(object);
    }
    SLresult sync(Stats& stats,SLAndroidSimpleBufferQueueState& state) {
        const auto result=(*queue)->GetState(queue,&state);
        if (result) return result;
        const auto previous=buffers.count();
        if (!buffers.sync(state.count)) return SL_RESULT_INTERNAL_ERROR;
        stats.consumed+=previous-state.count;
        if (playing && previous && !state.count) ++stats.drained;
        return SL_RESULT_SUCCESS;
    }
};

OpenSl::OpenSl()=default;
OpenSl::~OpenSl() {
    // New children always have larger tokens. Objects may remain live at the
    // frame limit, on guest errors or when Activity teardown cuts a run short.
    while (!objects_.empty()) objects_.erase(std::prev(objects_.end()));
}
void OpenSl::destroy(Word token) {
    for (;;) {
        const auto child=std::find_if(objects_.begin(),objects_.end(),
            [token](const auto& pair){return pair.second->parent==token;});
        if (child==objects_.end()) break;
        destroy(child->first);
    }
    objects_.erase(token);
}

Word OpenSl::create(const Arguments& a) {
    const auto op=a[0],owner=a[1];
    if (objects_.size()>=maxObjects || !next_) return SL_RESULT_RESOURCE_ERROR;
    a.writable(a[3],sizeof(Word));
    const auto request=a.load<A32SlRequest>(a[2]);
    const Word supported=op==SlEngine?mask(EngineId):op==SlPlayer?playerIds:0u;
    if ((request.requested&~idMask) || (request.required&~request.requested)) return invalid;
    if (request.required&~supported) return unsupported;
    std::array<SLInterfaceID,IdCount> selected{};
    std::array<SLboolean,IdCount> required{};
    Word count=0;
    for (Word i=0;i<IdCount;++i) if (request.requested&supported&mask(i)) {
        selected[count]=ids[i];
        required[count++]=!!(request.required&mask(i));
    }
    const auto parent=objects_.find(owner);
    if (op==SlEngine) {
        if (owner || request.numOptions>2) return invalid;
        if (!objects_.empty()) return SL_RESULT_RESOURCE_ERROR;
    } else if (parent==objects_.end() || !parent->second->engine) return precondition;
    auto item=std::make_unique<Object>(op,op==SlPlayer?request.mix:owner,request.buffers);
    SLresult result=invalid;
    if (op==SlEngine) {
        SLEngineOption options[2]{};
        for (Word i=0;i<request.numOptions;++i) {
            const auto key=request.options[2*i],value=request.options[2*i+1];
            if ((key!=SL_ENGINEOPTION_THREADSAFE && key!=SL_ENGINEOPTION_LOSSOFCONTROL) || value>1) return invalid;
            options[i]={key,value};
        }
        result=createEngine(&item->object,request.numOptions,options,count,selected.data(),required.data());
        if (!result) ++stats_.engines;
    } else if (op==SlMix) {
        const auto engine=parent->second->engine;
        result=(*engine)->CreateOutputMix(engine,&item->object,count,selected.data(),required.data());
        if (!result) ++stats_.mixes;
    } else {
        const auto engine=parent->second->engine;
        const auto mix=objects_.find(request.mix);
        if (mix==objects_.end() || mix->second->kind!=SlMix || mix->second->parent!=owner) return invalid;
        if (!request.buffers || request.buffers>PcmQueue::maxSlots) return invalid;
        if ((request.channels!=1 && request.channels!=2) || request.sampleRate<8000000 ||
            request.sampleRate>192000000 || (request.bits!=8 && request.bits!=16) ||
            request.bits!=request.container || request.endian!=SL_BYTEORDER_LITTLEENDIAN)
            return SL_RESULT_CONTENT_UNSUPPORTED;
        item->frameBytes=request.channels*(request.bits/8);
        SLDataLocator_AndroidSimpleBufferQueue queue{SL_DATALOCATOR_ANDROIDSIMPLEBUFFERQUEUE,request.buffers};
        SLDataFormat_PCM format{SL_DATAFORMAT_PCM,request.channels,request.sampleRate,request.bits,
                                request.container,request.mask,request.endian};
        SLDataSource source{&queue,&format};
        SLDataLocator_OutputMix sinkMix{SL_DATALOCATOR_OUTPUTMIX,mix->second->object};
        SLDataSink sink{&sinkMix,nullptr};
        result=(*engine)->CreateAudioPlayer(engine,&item->object,&source,&sink,count,selected.data(),required.data());
        if (!result) {
            ++stats_.players;
            stats_.rate=request.sampleRate/1000;
            stats_.channels=request.channels;
            stats_.bits=request.bits;
        }
    }
    if (result) return result;
    if (!item->object) return SL_RESULT_INTERNAL_ERROR;
    const auto token=next_++;
    objects_.emplace(token,std::move(item));
    a.store(a[3],token);
    return SL_RESULT_SUCCESS;
}

Word OpenSl::call(const Arguments& a) {
    const Word op=a[0],token=a[1],x=a[2],y=a[3];
    if (op==SlIds) {
        std::array<SLInterfaceID_,IdCount> values{};
        for (Word i=0;i<IdCount;++i) values[i]=*ids[i];
        a.write(x,values.data(),values.size());
        return SL_RESULT_SUCCESS;
    }
    if (op==SlEngine || op==SlMix || op==SlPlayer) return create(a);
    auto found=objects_.find(token);
    if (found==objects_.end()) return invalid;
    Object& item=*found->second;
    const auto object=item.object;
    const auto get=[&](auto fn,auto itf) -> Word {
        SLuint32 value=0;
        a.writable(x,sizeof(value));
        const auto result=fn(itf,&value);
        if (!result) a.store(x,value);
        return result;
    };
    switch (op) {
    case SlDestroy:destroy(token);return SL_RESULT_SUCCESS;
    case SlRealize:return (*object)->Realize(object,SL_BOOLEAN_FALSE);
    case SlResume:return (*object)->Resume(object,SL_BOOLEAN_FALSE);
    case SlAbort:(*object)->AbortAsyncOperation(object);return SL_RESULT_SUCCESS;
    case SlGetState:return get((*object)->GetState,object);
    case SlSetPriority:return (*object)->SetPriority(object,std::bit_cast<SLint32>(x),y);
    case SlGetPriority:{
        SLint32 priority=0;
        SLboolean preemptable=0;
        a.writable(x,4);a.writable(y,4);
        const auto result=(*object)->GetPriority(object,&priority,&preemptable);
        if (!result) { a.store(x,priority);a.store(y,preemptable); }
        return result;
    }
    case SlGetInterface:{
        void* output=nullptr;
        switch (x) {
        case ObjId:break;
        case EngineId:if (item.kind!=SlEngine) return unsupported;output=&item.engine;break;
        case PlayId:if (item.kind!=SlPlayer) return unsupported;output=&item.play;break;
        case SimpleId:if (item.kind!=SlPlayer) return unsupported;output=&item.queue;break;
        case ConfigId:if (item.kind!=SlPlayer) return unsupported;output=&item.config;break;
        default:return unsupported;
        }
        SLObjectItf base=nullptr;
        return (*object)->GetInterface(object,ids[x],output?output:&base);
    }
    case SlSetConfig:case SlGetConfig:{
        if (!item.config) return precondition;
        const auto key=configKey(x);
        if (!key) return unsupported;
        if (op==SlSetConfig) return (*item.config)->SetConfiguration(item.config,key,&y,sizeof(y));
        a.writable(y,4);
        SLuint32 value=0,size=sizeof(value);
        const auto result=(*item.config)->GetConfiguration(item.config,key,&size,&value);
        if (!result && size!=sizeof(value)) return SL_RESULT_INTERNAL_ERROR;
        if (!result) a.store(y,value);
        return result;
    }
    case SlEnqueue:case SlQueueState:case SlClear:{
        if (!item.queue) return precondition;
        if (op==SlClear) {
            const auto result=(*item.queue)->Clear(item.queue);
            if (!result) { item.buffers.clear();item.lastEnqueue={};++stats_.clears; }
            return result;
        }
        SLAndroidSimpleBufferQueueState state{};
        if (op==SlQueueState || !item.buffers.available()) {
            if (const auto result=item.sync(stats_,state)) return result;
        }
        if (op==SlQueueState) {
            a.store(x,state);
            return SL_RESULT_SUCCESS;
        }
        if (!x || !y || y>PcmQueue::maxBytes || y%item.frameBytes) return invalid;
        if (!item.buffers.available()) return SL_RESULT_BUFFER_INSUFFICIENT;
        a.readable(x,y);
        auto data=item.buffers.prepare(y);
        if (!data) return SL_RESULT_MEMORY_FAILURE;
        a.read(x,data,y);
        const auto result=(*item.queue)->Enqueue(item.queue,data,y);
        if (!result) {
            item.buffers.commit();
            if (item.playing) {
                const auto now=Object::Clock::now();
                if (item.lastEnqueue!=Object::Clock::time_point{}) {
                    const auto us=std::chrono::duration_cast<std::chrono::microseconds>(now-item.lastEnqueue).count();
                    stats_.peakGapUs=std::max<std::uint64_t>(stats_.peakGapUs,us);
                }
                item.lastEnqueue=now;
            }
            ++stats_.buffers;
            stats_.bytes+=y;
        }
        return result;
    }
    default:break;
    }
    const auto play=item.play;
    if (!play) return precondition;
    switch (op) {
    case SlSetPlay: {
        const auto result=(*play)->SetPlayState(play,x);
        if (!result) {
            item.playing=x==SL_PLAYSTATE_PLAYING;
            if (!item.playing) item.lastEnqueue={};
        }
        return result;
    }
    case SlGetPlay:return get((*play)->GetPlayState,play);
    case SlDuration:return get((*play)->GetDuration,play);
    case SlPosition:return get((*play)->GetPosition,play);
    case SlSetMarker:return (*play)->SetMarkerPosition(play,x);
    case SlGetMarker:return get((*play)->GetMarkerPosition,play);
    case SlClearMarker:return (*play)->ClearMarkerPosition(play);
    case SlSetPeriod:return (*play)->SetPositionUpdatePeriod(play,x);
    case SlGetPeriod:return get((*play)->GetPositionUpdatePeriod,play);
    default:return unsupported;
    }
}

Word OpenSl::dispatch(const Arguments& a) {
    Word status;
    try { status=call(a); }
    catch (const std::bad_alloc&) { status=SL_RESULT_MEMORY_FAILURE; }
    catch (const std::invalid_argument&) { status=invalid; }
    if (status) {
        ++stats_.errors;
        stats_.lastOp=a[0];
        stats_.lastError=status;
    }
    return status;
}

void OpenSl::report(std::ostream& out) const {
    const auto& s=stats_;
    out<<"{\"engines\":"<<s.engines<<",\"mixes\":"<<s.mixes<<",\"players\":"<<s.players
       <<",\"rate\":"<<s.rate<<",\"channels\":"<<s.channels<<",\"bits\":"<<s.bits
       <<",\"buffers\":"<<s.buffers<<",\"bytes\":"<<s.bytes<<",\"consumed\":"<<s.consumed
       <<",\"clears\":"<<s.clears<<",\"live\":"<<objects_.size()<<",\"errors\":"<<s.errors
       <<",\"last_op\":"<<s.lastOp<<",\"last_error\":"<<s.lastError<<'}';
}
}
