#pragma once
#include <array>
#include <cstdint>
#include <vector>

namespace a32bridge::audio {
// The executor is the only producer. OpenSL owns each submitted pointer
// until its FIFO reports consumption or a successful Clear/Destroy. Keep
// the backing allocation over successive cycles of the ring.
class PcmQueue {
public:
    static constexpr std::uint32_t maxSlots=32,maxBytes=256*1024;
    explicit PcmQueue(std::uint32_t capacity=0) : capacity_(capacity<=maxSlots?capacity:0) {}
    bool available() const noexcept { return queued_<capacity_; }
    std::uint8_t* prepare(std::uint32_t bytes) {
        if (!available() || !bytes || bytes>maxBytes) return nullptr;
        auto& buffer=buffers_[(head_+queued_)%capacity_];
        buffer.resize(bytes);
        return buffer.data();
    }
    void commit() noexcept { if (available()) ++queued_; }
    bool sync(std::uint32_t pending) noexcept {
        if (pending>queued_) return false;
        if (pending!=queued_) head_=(head_+queued_-pending)%capacity_;
        queued_=pending;
        return true;
    }
    std::uint32_t count() const noexcept { return queued_; }
    void clear() noexcept { head_=queued_=0; }
private:
    std::array<std::vector<std::uint8_t>,maxSlots> buffers_{};
    std::uint32_t capacity_,head_=0,queued_=0;
};
}
