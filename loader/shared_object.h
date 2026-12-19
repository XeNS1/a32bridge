#pragma once
#include "guest_memory.h"
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace a32bridge {
struct GuestSymbol {
    std::uint32_t address, size;
    std::uint8_t type;
};
enum class SharedObjectState { Linked, Initializing, Ready, Finalizing, Closed, Failed };
struct LoadedSharedObject {
    GuestMemory memory;
    std::map<std::string,GuestSymbol> exports;
    std::uint32_t load_bias, stack_pointer, load_segments, relocations, relro_pages;
    std::uint64_t bss_bytes;
    std::vector<std::uint32_t> relocation_types;
    std::uint32_t dependency_count=0;
    std::uint32_t packed_relocations=0,relr_relocations=0;
    std::vector<std::uint32_t> initializers,finalizers;
    SharedObjectState state=SharedObjectState::Linked;
    std::uint32_t function(const std::string& name) const;
};
struct GuestSharedLibrary {
    std::string_view soname;
    std::span<const std::uint8_t> bytes;
};
// EABI5 ET_DYN with eager REL binding. The single-object entry point requires
// a self-contained image. The group entry point resolves supplied dependencies.
LoadedSharedObject loadSharedObject32(std::span<const std::uint8_t> file,
                                    std::uint32_t bias=0x10000000);
LoadedSharedObject linkSharedObjects32(std::span<const std::uint8_t> root,
                                    std::span<const GuestSharedLibrary> libraries,
                                    std::uint32_t bias=0x10000000);
}
