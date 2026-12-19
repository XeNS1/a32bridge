#pragma once
#include <chrono>
#include <utility>

namespace a32bridge {
// Called by an opted-in presenter before each window buffer swap. Budget
// work already done by the renderer against the period. A late frame starts
// a new cadence, so a loading pause never creates a burst of catch-up frames.
class FramePacer {
public:
    using Clock=std::chrono::steady_clock;
    using Time=Clock::time_point;
    static constexpr auto period=std::chrono::nanoseconds{16666667};
    void ready(Time now=Clock::now()) noexcept {
        pending_=now<next_?next_:Time{};
        next_=(now<next_?next_:now)+period;
    }
    bool pending() const noexcept { return pending_!=Time{}; }
    Time take() noexcept { return std::exchange(pending_,{}); }
private:
    Time next_{},pending_{};
};
}
