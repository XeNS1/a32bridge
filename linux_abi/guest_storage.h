#pragma once

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace a32bridge {

// The guest has no way to supply host filenames or descriptors. A volume
// receives one bounded, checksummed image containing only its own entries.
class GuestStorage {
public:
    static constexpr std::size_t maxBytes=18u<<20;
    virtual ~GuestStorage()=default;
    // Empty means no image was ever published. Invalid existing data must
    // fail the mount rather than being silently replaced by a new profile.
    virtual std::vector<std::uint8_t> load()=0;
    // A nonzero errno guarantees the previous image is still the committed one.
    virtual int publish(std::span<const std::uint8_t> image) noexcept=0;
    virtual int sync() noexcept=0;
};

// The executor supplies its own private app directory. The fixed child
// directory, exclusive lock and atomic rename are private to this profile.
std::shared_ptr<GuestStorage> privateGuestStorage(const std::string& appDirectory);
}
