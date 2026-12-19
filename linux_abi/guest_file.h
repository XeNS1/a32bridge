#pragma once

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace a32bridge {
class GuestStorage;
// An immutable input or explicit writable mount supplied by the executor.
struct GuestFile {
    std::string path;
    std::vector<std::uint8_t> contents;
    // Large assets can be backed by a private host mapping. Descriptors and
    // guest mmap use the same immutable bytes for the entire process lifetime.
    struct Backing {
        virtual ~Backing()=default;
        virtual std::span<const std::uint8_t> bytes() const noexcept=0;
    };
    std::shared_ptr<const Backing> backing{};
    // A process-local filesystem by default. Persistent mounts are opt-in
    // and use the same private volume for all roots of an execution.
    bool scratch_directory=false;
    std::shared_ptr<GuestStorage> storage{};
    // Explicit read-only children of a scratch mount. Paths are relative to
    // this mount. The volume stores neither the list nor the asset bytes.
    struct Input {
        std::string relative;
        std::shared_ptr<const Backing> backing;
    };
    std::vector<Input> inputs{};
    static GuestFile scratchDirectory(std::string path,std::shared_ptr<GuestStorage> volume={}) {
        return {std::move(path),{},{},true,std::move(volume)};
    }
    std::span<const std::uint8_t> bytes() const noexcept {
        return backing?backing->bytes():std::span<const std::uint8_t>(contents);
    }
};
}
