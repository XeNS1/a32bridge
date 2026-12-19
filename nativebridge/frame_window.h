#pragma once
#include "engine.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>

namespace a32bridge::nb {
// Aggregates only. A window covers complete intervals between swaps,
// excluding startup, app background time and surface transitions.
class FrameWindow {
public:
    using Clock=std::chrono::steady_clock;
    using Count=std::uint64_t;
    static constexpr unsigned capacity=600;
    struct Summary {
        Count intervals=0,elapsedUs=0,over33=0,over100=0,maxUs=0,maxSwapUs=0;
        Count cacheClears=0,jitUs=0,generatedBytes=0,emptyQueues=0,pcmGapUs=0;
        Count p95Us=0,p99Us=0,peakIndex=0,peakJitUs=0,peakSwapUs=0,peakPcmUs=0;
    };
    void reset() noexcept { active_=false; }
    void sample(Clock::time_point now,Count swapUs,const ExecutionCounters& c,
                Count emptyQueues,Count pcmGapUs) noexcept {
        if (!active_) {
            active_=true;
            anchor_=c;
            empty_=emptyQueues;
            stats_={};
        } else {
            const Count us=std::chrono::duration_cast<std::chrono::microseconds>(now-last_).count();
            if (stats_.intervals<capacity) gaps_[stats_.intervals]=us;
            ++stats_.intervals;
            stats_.elapsedUs+=us;
            stats_.over33+=us>33000;
            stats_.over100+=us>100000;
            if (!stats_.peakIndex || us>stats_.maxUs) {
                stats_.maxUs=us;
                stats_.peakIndex=stats_.intervals;
                stats_.peakJitUs=(c.translation_ns-lastJitNs_)/1000;
                stats_.peakSwapUs=swapUs;
                stats_.peakPcmUs=pcmGapUs;
            }
            stats_.maxSwapUs=std::max(stats_.maxSwapUs,swapUs);
            stats_.pcmGapUs=std::max(stats_.pcmGapUs,pcmGapUs);
            stats_.emptyQueues=emptyQueues-empty_;
            stats_.cacheClears=c.cache_clears-anchor_.cache_clears;
            stats_.jitUs=(c.translation_ns-anchor_.translation_ns)/1000;
            stats_.generatedBytes=c.generated_bytes-anchor_.generated_bytes;
        }
        last_=now;
        lastJitNs_=c.translation_ns;
    }
    Summary flush() noexcept {
        auto result=stats_;
        if (result.intervals && result.intervals<=capacity) {
            std::sort(gaps_.begin(),gaps_.begin()+result.intervals);
            result.p95Us=gaps_[(95*result.intervals-1)/100];
            result.p99Us=gaps_[(99*result.intervals-1)/100];
        }
        // Keep this presentation as the start of the next window.
        anchor_.cache_clears+=result.cacheClears;
        anchor_.translation_ns+=result.jitUs*1000;
        anchor_.generated_bytes+=result.generatedBytes;
        empty_+=result.emptyQueues;
        stats_={};
        return result;
    }
private:
    bool active_=false;
    Clock::time_point last_{};
    ExecutionCounters anchor_;
    Count empty_=0,lastJitNs_=0;
    std::array<Count,capacity> gaps_{};
    Summary stats_;
};
}
