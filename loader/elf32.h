#pragma once
#include "guest_memory.h"
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace a32bridge {
constexpr std::uint32_t kGuestElfStackSize=65536;
inline std::uint32_t guestStackSize(const GuestMemory& memory) {
    return memory.isApplication() ? 1024*1024 : kGuestElfStackSize;
}
struct LoadedElf {
    GuestMemory memory;
    std::uint32_t entry;
    std::uint32_t stack_pointer;
    std::uint32_t load_segments;
    std::uint64_t bss_bytes;
    std::uint32_t initial_break;
    std::uint32_t program_entry=0,interpreter_bias=0;
    std::string executable_path;
    std::vector<std::uint8_t> command_line;
};
struct ElfStartup {
    std::string_view executable="/a32bridge/guest.elf";
    std::span<const std::string_view> arguments{}; // Additional arguments after argv[0].
    std::span<const std::string_view> environment{};
    GuestProfile profile=GuestProfile::Probe;
};
// Freestanding ARM EABI5 ET_EXEC only; rejects dynamic loader/TLS requirements.
LoadedElf loadElf32(std::span<const std::uint8_t> file,const ElfStartup& startup={});
// Map the executable and the explicitly supplied ELF interpreter. The
// interpreter receives the executable metadata through the guest initial stack.
LoadedElf loadInterpretedElf32(std::span<const std::uint8_t> program,std::string_view interpreter_path,
                              std::span<const std::uint8_t> interpreter,const ElfStartup& startup={});
}
