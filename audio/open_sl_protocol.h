#pragma once
#include <stdint.h>

// SVC(op, object token, x, y) -> SLresult. Guest pointers are only valid
// during the call. Android handles, function pointers and PCM storage never
// cross the ABI. The engine, mix and player form an ownership tree.
#define A32_OPENSL 0xa503
enum A32SlCall : uint32_t {
    SlIds=1, SlEngine, SlMix, SlPlayer, SlDestroy, SlRealize, SlResume, SlAbort,
    SlGetState, SlGetInterface, SlSetConfig, SlGetConfig, SlSetPlay, SlGetPlay,
    SlDuration, SlPosition, SlEnqueue, SlClear, SlQueueState, SlSetMarker,
    SlGetMarker, SlClearMarker, SlSetPeriod, SlGetPeriod, SlSetPriority, SlGetPriority
};
enum A32SlId : uint32_t {
    ObjId, EngineId, PlayId, QueueId, SimpleId, ConfigId, RecordId, MixId, IdCount
};
enum A32SlKey : uint32_t { StreamKey=1, PerformanceKey };
struct A32SlRequest {
    uint32_t requested,required;
    uint32_t numOptions,options[4];
    uint32_t mix,buffers,channels,sampleRate,bits,container,mask,endian;
};
static_assert(sizeof(A32SlRequest)==15*4);
