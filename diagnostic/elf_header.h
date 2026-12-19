#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace a32bridge::diagnostic {

// A header probe, not an ELF loader: validity does not assert loadability or ISA
// compatibility. Unknown nonzero machines retain their numeric identity.
struct ElfHeaderResult {
    bool valid = false;
    std::string_view error;
    std::optional<std::uint8_t> elf_class;
    std::optional<std::uint8_t> data_encoding;
    std::optional<std::uint16_t> machine;
    std::optional<std::uint16_t> type;
    std::optional<std::uint16_t> header_size;
};

[[nodiscard]] ElfHeaderResult ParseElfHeader(std::span<const std::byte> bytes) noexcept;
[[nodiscard]] std::string_view ElfClassName(std::uint8_t value) noexcept;
[[nodiscard]] std::string_view ElfEndianName(std::uint8_t value) noexcept;
[[nodiscard]] std::string_view ElfMachineName(std::uint16_t value) noexcept;

} // namespace a32bridge::diagnostic
