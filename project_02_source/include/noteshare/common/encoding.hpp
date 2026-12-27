#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "noteshare/common/error.hpp"

namespace noteshare::common {

std::string hex_encode(const std::uint8_t* data, std::size_t len);
std::string hex_encode(const std::vector<std::uint8_t>& bytes);
Result<std::vector<std::uint8_t>> hex_decode(std::string_view hex);

/**
 * RFC 4648 Section 5 Base64URL encoding without '=' padding (used by JWT and share URLs).
 */
std::string base64url_encode(const std::uint8_t* data, std::size_t len);
std::string base64url_encode(const std::vector<std::uint8_t>& bytes);
std::string base64url_encode_string(std::string_view text);

Result<std::vector<std::uint8_t>> base64url_decode(std::string_view encoded);
Result<std::string> base64url_decode_to_string(std::string_view encoded);

/** Strict RFC 3629 check: rejects overlong forms, surrogates, and values above U+10FFFF. */
bool is_valid_utf8(std::string_view text) noexcept;

}  // namespace noteshare::common
