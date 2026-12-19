#include "elf_header.h"

namespace a32bridge::diagnostic {
namespace {

std::uint8_t Byte(std::span<const std::byte> bytes, std::size_t index) noexcept {
    return std::to_integer<std::uint8_t>(bytes[index]);
}

std::uint16_t Word(std::span<const std::byte> bytes, std::size_t offset,
                   bool little) noexcept {
    const auto first = static_cast<std::uint16_t>(Byte(bytes, offset));
    const auto second = static_cast<std::uint16_t>(Byte(bytes, offset + 1));
    return little ? static_cast<std::uint16_t>(first | (second << 8))
                  : static_cast<std::uint16_t>((first << 8) | second);
}

std::uint32_t Dword(std::span<const std::byte> bytes, std::size_t offset,
                    bool little) noexcept {
    const auto first = static_cast<std::uint32_t>(Word(bytes, offset, little));
    const auto second = static_cast<std::uint32_t>(Word(bytes, offset + 2, little));
    return little ? first | (second << 16) : (first << 16) | second;
}

} // namespace

ElfHeaderResult ParseElfHeader(std::span<const std::byte> bytes) noexcept {
    ElfHeaderResult result;
    if (bytes.size() < 4) {
        result.error = "truncated_ident";
        return result;
    }
    if (Byte(bytes, 0) != 0x7f || Byte(bytes, 1) != 'E' ||
        Byte(bytes, 2) != 'L' || Byte(bytes, 3) != 'F') {
        result.error = "invalid_magic";
        return result;
    }
    if (bytes.size() < 16) {
        result.error = "truncated_ident";
        return result;
    }
    result.elf_class = Byte(bytes, 4);
    result.data_encoding = Byte(bytes, 5);
    if (*result.elf_class != 1 && *result.elf_class != 2) {
        result.error = "invalid_class";
        return result;
    }
    if (*result.data_encoding != 1 && *result.data_encoding != 2) {
        result.error = "invalid_data_encoding";
        return result;
    }
    if (Byte(bytes, 6) != 1) {
        result.error = "invalid_ident_version";
        return result;
    }
    const bool little = *result.data_encoding == 1;
    const std::size_t required = *result.elf_class == 1 ? 52 : 64;
    if (bytes.size() >= 20) {
        result.type = Word(bytes, 16, little);
        result.machine = Word(bytes, 18, little);
    }
    if (bytes.size() < required) {
        result.error = "truncated_header";
        return result;
    }
    if (Dword(bytes, 20, little) != 1) {
        result.error = "invalid_header_version";
        return result;
    }
    const std::size_t size_offset = *result.elf_class == 1 ? 40 : 52;
    result.header_size = Word(bytes, size_offset, little);
    if (*result.header_size != required) {
        result.error = "invalid_header_size";
        return result;
    }
    if (*result.machine == 0) {
        result.error = "unspecified_machine";
        return result;
    }
    result.valid = true;
    return result;
}

std::string_view ElfClassName(std::uint8_t value) noexcept {
    if (value == 1) return "ELF32";
    if (value == 2) return "ELF64";
    return "unknown";
}

std::string_view ElfEndianName(std::uint8_t value) noexcept {
    if (value == 1) return "little";
    if (value == 2) return "big";
    return "unknown";
}

std::string_view ElfMachineName(std::uint16_t value) noexcept {
    switch (value) {
    case 0: return "EM_NONE";
    case 3: return "EM_386";
    case 40: return "EM_ARM";
    case 62: return "EM_X86_64";
    case 183: return "EM_AARCH64";
    case 243: return "EM_RISCV";
    default: return "unknown";
    }
}

} // namespace a32bridge::diagnostic
