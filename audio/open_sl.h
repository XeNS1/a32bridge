#pragma once
#include "open_sl_protocol.h"
#include "arguments.h"
#include <map>
#include <memory>
#include <ostream>

namespace a32bridge::audio {
class OpenSl {
public:
    using Word=std::uint32_t;
    struct Stats {
        std::uint64_t engines=0,mixes=0,players=0,buffers=0,bytes=0,consumed=0,clears=0;
        // A drained queue is observable. It need not mean an audible underrun.
        std::uint64_t drained=0,peakGapUs=0;
        Word lastOp=0,lastError=0,errors=0,rate=0,channels=0,bits=0;
    };
    OpenSl();
    ~OpenSl();
    OpenSl(const OpenSl&)=delete;
    OpenSl& operator=(const OpenSl&)=delete;
    Word dispatch(const graphics::Arguments& args);
    const Stats& stats() const noexcept { return stats_; }
    std::uint64_t takePeakGapUs() noexcept {
        const auto gap=stats_.peakGapUs;
        stats_.peakGapUs=0;
        return gap;
    }
    void report(std::ostream& out) const;
private:
    struct Object;
    std::map<Word,std::unique_ptr<Object>> objects_;
    Word next_=1;
    Stats stats_;
    Word create(const graphics::Arguments& args);
    Word call(const graphics::Arguments& args);
    void destroy(Word token);
};
}
