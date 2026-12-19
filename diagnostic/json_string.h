#pragma once

#include <cstddef>
#include <ostream>
#include <string_view>

namespace a32bridge::diagnostic {
namespace detail {

inline std::size_t Utf8SequenceSize(std::string_view value, std::size_t index) noexcept {
    const auto byte = [&](std::size_t offset) {
        return static_cast<unsigned char>(value[index + offset]);
    };
    const auto first = byte(0);
    const std::size_t size = first >= 0xc2 && first <= 0xdf ? 2 :
                             first >= 0xe0 && first <= 0xef ? 3 :
                             first >= 0xf0 && first <= 0xf4 ? 4 : 0;
    if (size == 0 || value.size() - index < size) return 0;
    for (std::size_t offset = 1; offset < size; ++offset) {
        if (byte(offset) < 0x80 || byte(offset) > 0xbf) return 0;
    }
    if (first == 0xe0 && byte(1) < 0xa0) return 0; // Overlong encoding.
    if (first == 0xed && byte(1) >= 0xa0) return 0; // Surrogate code point.
    if (first == 0xf0 && byte(1) < 0x90) return 0; // Overlong encoding.
    if (first == 0xf4 && byte(1) >= 0x90) return 0; // Beyond Unicode limit.
    return size;
}

} // namespace detail

// Preserve valid UTF-8; escape controls and malformed bytes. A diagnostic from
// an unexpected property value must still be valid JSON rather than raw text.
inline void WriteJsonString(std::ostream& out, std::string_view value) {
    constexpr char hex[] = "0123456789abcdef";
    out << '"';
    for (std::size_t index = 0; index < value.size(); ++index) {
        const auto byte = static_cast<unsigned char>(value[index]);
        switch (byte) {
        case '"': out << "\\\""; break;
        case '\\': out << "\\\\"; break;
        case '\b': out << "\\b"; break;
        case '\f': out << "\\f"; break;
        case '\n': out << "\\n"; break;
        case '\r': out << "\\r"; break;
        case '\t': out << "\\t"; break;
        default:
            if (byte >= 0x80) {
                const auto size = detail::Utf8SequenceSize(value, index);
                if (size != 0) {
                    out.write(value.data() + index, static_cast<std::streamsize>(size));
                    index += size - 1;
                    break;
                }
            }
            if (byte < 0x20 || byte >= 0x80) {
                out << "\\u00" << hex[byte >> 4] << hex[byte & 15];
            } else {
                out << static_cast<char>(byte);
            }
        }
    }
    out << '"';
}

} // namespace a32bridge::diagnostic
