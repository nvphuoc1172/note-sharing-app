#include "noteshare/common/encoding.hpp"

#include <array>

namespace noteshare::common {

namespace {

constexpr char kHexDigits[] = "0123456789abcdef";
constexpr char kBase64UrlAlphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

int hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

int base64url_value(unsigned char c) noexcept {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

}  // namespace

std::string hex_encode(const std::uint8_t* data, std::size_t len) {
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(kHexDigits[(data[i] >> 4) & 0x0F]);
        out.push_back(kHexDigits[data[i] & 0x0F]);
    }
    return out;
}

std::string hex_encode(const std::vector<std::uint8_t>& bytes) {
    return hex_encode(bytes.data(), bytes.size());
}

Result<std::vector<std::uint8_t>> hex_decode(std::string_view hex) {
    if (hex.size() % 2 != 0) {
        return Result<std::vector<std::uint8_t>>::fail(
            ErrorCode::InvalidInput, "Hex string must have even length");
    }
    std::vector<std::uint8_t> out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const int hi = hex_nibble(hex[i]);
        const int lo = hex_nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            return Result<std::vector<std::uint8_t>>::fail(
                ErrorCode::InvalidInput, "Invalid character in hex string");
        }
        out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
    }
    return Result<std::vector<std::uint8_t>>::ok(std::move(out));
}

std::string base64url_encode(const std::uint8_t* data, std::size_t len) {
    std::string out;
    out.reserve(((len + 2) / 3) * 4);

    std::size_t i = 0;
    while (i + 3 <= len) {
        const std::uint32_t triple = (static_cast<std::uint32_t>(data[i]) << 16) |
                                     (static_cast<std::uint32_t>(data[i + 1]) << 8) |
                                     static_cast<std::uint32_t>(data[i + 2]);
        out.push_back(kBase64UrlAlphabet[(triple >> 18) & 0x3F]);
        out.push_back(kBase64UrlAlphabet[(triple >> 12) & 0x3F]);
        out.push_back(kBase64UrlAlphabet[(triple >> 6) & 0x3F]);
        out.push_back(kBase64UrlAlphabet[triple & 0x3F]);
        i += 3;
    }

    const std::size_t rem = len - i;
    if (rem == 1) {
        const std::uint32_t triple = static_cast<std::uint32_t>(data[i]) << 16;
        out.push_back(kBase64UrlAlphabet[(triple >> 18) & 0x3F]);
        out.push_back(kBase64UrlAlphabet[(triple >> 12) & 0x3F]);
    } else if (rem == 2) {
        const std::uint32_t triple = (static_cast<std::uint32_t>(data[i]) << 16) |
                                     (static_cast<std::uint32_t>(data[i + 1]) << 8);
        out.push_back(kBase64UrlAlphabet[(triple >> 18) & 0x3F]);
        out.push_back(kBase64UrlAlphabet[(triple >> 12) & 0x3F]);
        out.push_back(kBase64UrlAlphabet[(triple >> 6) & 0x3F]);
    }

    return out;
}

std::string base64url_encode(const std::vector<std::uint8_t>& bytes) {
    return base64url_encode(bytes.data(), bytes.size());
}

std::string base64url_encode_string(std::string_view text) {
    return base64url_encode(
        reinterpret_cast<const std::uint8_t*>(text.data()), text.size());
}

Result<std::vector<std::uint8_t>> base64url_decode(std::string_view encoded) {
    // Reject '=' padding or invalid length mod 4 == 1 per strict RFC 7515 Base64URL rules
    if (encoded.size() % 4 == 1) {
        return Result<std::vector<std::uint8_t>>::fail(
            ErrorCode::InvalidInput, "Invalid Base64URL length");
    }

    std::vector<std::uint8_t> out;
    out.reserve((encoded.size() * 3) / 4);

    std::size_t i = 0;
    while (i + 4 <= encoded.size()) {
        const int v0 = base64url_value(static_cast<unsigned char>(encoded[i]));
        const int v1 = base64url_value(static_cast<unsigned char>(encoded[i + 1]));
        const int v2 = base64url_value(static_cast<unsigned char>(encoded[i + 2]));
        const int v3 = base64url_value(static_cast<unsigned char>(encoded[i + 3]));
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
            return Result<std::vector<std::uint8_t>>::fail(
                ErrorCode::InvalidInput, "Invalid character in Base64URL string");
        }
        const std::uint32_t triple = (static_cast<std::uint32_t>(v0) << 18) |
                                     (static_cast<std::uint32_t>(v1) << 12) |
                                     (static_cast<std::uint32_t>(v2) << 6) |
                                     static_cast<std::uint32_t>(v3);
        out.push_back(static_cast<std::uint8_t>((triple >> 16) & 0xFF));
        out.push_back(static_cast<std::uint8_t>((triple >> 8) & 0xFF));
        out.push_back(static_cast<std::uint8_t>(triple & 0xFF));
        i += 4;
    }

    const std::size_t rem = encoded.size() - i;
    if (rem == 2) {
        const int v0 = base64url_value(static_cast<unsigned char>(encoded[i]));
        const int v1 = base64url_value(static_cast<unsigned char>(encoded[i + 1]));
        if (v0 < 0 || v1 < 0 || (v1 & 0x0F) != 0) {
            return Result<std::vector<std::uint8_t>>::fail(
                ErrorCode::InvalidInput, "Malformed trailing Base64URL quantum");
        }
        const std::uint32_t triple =
            (static_cast<std::uint32_t>(v0) << 18) | (static_cast<std::uint32_t>(v1) << 12);
        out.push_back(static_cast<std::uint8_t>((triple >> 16) & 0xFF));
    } else if (rem == 3) {
        const int v0 = base64url_value(static_cast<unsigned char>(encoded[i]));
        const int v1 = base64url_value(static_cast<unsigned char>(encoded[i + 1]));
        const int v2 = base64url_value(static_cast<unsigned char>(encoded[i + 2]));
        if (v0 < 0 || v1 < 0 || v2 < 0 || (v2 & 0x03) != 0) {
            return Result<std::vector<std::uint8_t>>::fail(
                ErrorCode::InvalidInput, "Malformed trailing Base64URL quantum");
        }
        const std::uint32_t triple = (static_cast<std::uint32_t>(v0) << 18) |
                                     (static_cast<std::uint32_t>(v1) << 12) |
                                     (static_cast<std::uint32_t>(v2) << 6);
        out.push_back(static_cast<std::uint8_t>((triple >> 16) & 0xFF));
        out.push_back(static_cast<std::uint8_t>((triple >> 8) & 0xFF));
    }

    return Result<std::vector<std::uint8_t>>::ok(std::move(out));
}

Result<std::string> base64url_decode_to_string(std::string_view encoded) {
    auto bytes_res = base64url_decode(encoded);
    if (!bytes_res) {
        return Result<std::string>::fail(bytes_res.error().code, bytes_res.error().message);
    }
    const auto& b = bytes_res.value();
    return Result<std::string>::ok(
        std::string(reinterpret_cast<const char*>(b.data()), b.size()));
}

bool is_valid_utf8(std::string_view text) noexcept {
    std::size_t i = 0;
    while (i < text.size()) {
        const auto lead = static_cast<unsigned char>(text[i]);
        if (lead < 0x80) {
            ++i;
            continue;
        }

        std::size_t len = 0;
        std::uint32_t code_point = 0;
        std::uint32_t min_value = 0;
        if ((lead & 0xE0) == 0xC0) {
            len = 2;
            code_point = lead & 0x1FU;
            min_value = 0x80;
        } else if ((lead & 0xF0) == 0xE0) {
            len = 3;
            code_point = lead & 0x0FU;
            min_value = 0x800;
        } else if ((lead & 0xF8) == 0xF0) {
            len = 4;
            code_point = lead & 0x07U;
            min_value = 0x10000;
        } else {
            return false;
        }

        if (text.size() - i < len) {
            return false;
        }
        for (std::size_t k = 1; k < len; ++k) {
            const auto cont = static_cast<unsigned char>(text[i + k]);
            if ((cont & 0xC0) != 0x80) {
                return false;
            }
            code_point = (code_point << 6) | (cont & 0x3FU);
        }
        if (code_point < min_value || code_point > 0x10FFFF ||
            (code_point >= 0xD800 && code_point <= 0xDFFF)) {
            return false;
        }
        i += len;
    }
    return true;
}

}  // namespace noteshare::common
