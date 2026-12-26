#include "noteshare/auth/jwt_manager.hpp"

#include <array>
#include <vector>

#include <nlohmann/json.hpp>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include "noteshare/common/encoding.hpp"

namespace noteshare::auth {

namespace {
constexpr std::size_t kHmacSha256Bytes = 32;
constexpr std::size_t kJtiRandomBytes = 16;
}  // namespace

JwtManager::JwtManager(
    std::string signing_secret,
    std::int64_t default_ttl_seconds,
    std::shared_ptr<common::IClock> clock)
    : signing_secret_(std::move(signing_secret)),
      default_ttl_seconds_(default_ttl_seconds),
      clock_(clock ? std::move(clock) : common::default_system_clock()) {}

JwtManager::~JwtManager() {
    if (!signing_secret_.empty()) {
        OPENSSL_cleanse(signing_secret_.data(), signing_secret_.size());
    }
}

common::Result<std::string> JwtManager::compute_hmac_sha256_raw(
    std::string_view signing_input) const {
    if (signing_secret_.size() < kMinSecretBytes) {
        return common::Result<std::string>::fail(
            common::ErrorCode::InternalError,
            "JWT signing secret must be at least 32 bytes for HS256");
    }

    std::array<unsigned char, EVP_MAX_MD_SIZE> mac{};
    unsigned int mac_len = 0;
    unsigned char* res = HMAC(
        EVP_sha256(),
        signing_secret_.data(),
        static_cast<int>(signing_secret_.size()),
        reinterpret_cast<const unsigned char*>(signing_input.data()),
        signing_input.size(),
        mac.data(),
        &mac_len);

    if (res == nullptr || mac_len != kHmacSha256Bytes) {
        return common::Result<std::string>::fail(
            common::ErrorCode::CryptoError, "Failed to compute JWT HMAC-SHA256");
    }

    return common::Result<std::string>::ok(
        std::string(reinterpret_cast<const char*>(mac.data()), mac_len));
}

common::Result<IssuedJwt> JwtManager::issue_token(
    std::int64_t user_id,
    const std::string& username,
    std::optional<std::int64_t> ttl_override_seconds) const {
    if (user_id <= 0 || username.empty()) {
        return common::Result<IssuedJwt>::fail(
            common::ErrorCode::InvalidInput,
            "Cannot issue JWT for invalid user identity");
    }

    const std::int64_t ttl = ttl_override_seconds.value_or(default_ttl_seconds_);
    if (ttl <= 0) {
        return common::Result<IssuedJwt>::fail(
            common::ErrorCode::InvalidInput, "JWT TTL must be positive");
    }

    std::array<std::uint8_t, kJtiRandomBytes> jti_bytes{};
    if (RAND_bytes(jti_bytes.data(), static_cast<int>(jti_bytes.size())) != 1) {
        return common::Result<IssuedJwt>::fail(
            common::ErrorCode::CryptoError, "CSPRNG failed to generate JWT jti");
    }

    const std::int64_t now = clock_->now_unix_seconds();
    JwtClaims claims;
    claims.user_id = user_id;
    claims.username = username;
    claims.issued_at = now;
    claims.expires_at = now + ttl;
    claims.jti = common::hex_encode(jti_bytes.data(), jti_bytes.size());

    const nlohmann::json header_json = {
        {"alg", "HS256"},
        {"typ", "JWT"}
    };
    const nlohmann::json payload_json = {
        {"sub", std::to_string(claims.user_id)},
        {"uid", claims.user_id},
        {"usr", claims.username},
        {"iat", claims.issued_at},
        {"exp", claims.expires_at},
        {"jti", claims.jti}
    };

    const std::string header_b64 = common::base64url_encode_string(header_json.dump());
    const std::string payload_b64 = common::base64url_encode_string(payload_json.dump());
    const std::string signing_input = header_b64 + "." + payload_b64;

    auto mac_res = compute_hmac_sha256_raw(signing_input);
    if (!mac_res) {
        return common::Result<IssuedJwt>::fail(
            mac_res.error().code, mac_res.error().message);
    }

    const auto& raw_mac = mac_res.value();
    const std::string sig_b64 = common::base64url_encode(
        reinterpret_cast<const std::uint8_t*>(raw_mac.data()), raw_mac.size());

    IssuedJwt issued;
    issued.token = signing_input + "." + sig_b64;
    issued.claims = std::move(claims);
    return common::Result<IssuedJwt>::ok(std::move(issued));
}

common::Result<JwtClaims> JwtManager::verify_token(std::string_view token) const {
    if (token.empty() || token.size() > 4096) {
        return common::Result<JwtClaims>::fail(
            common::ErrorCode::Unauthorized, "Malformed or missing session token");
    }

    const std::size_t first_dot = token.find('.');
    if (first_dot == std::string_view::npos || first_dot == 0) {
        return common::Result<JwtClaims>::fail(
            common::ErrorCode::Unauthorized, "Invalid JWT format");
    }

    const std::size_t second_dot = token.find('.', first_dot + 1);
    if (second_dot == std::string_view::npos || second_dot == first_dot + 1) {
        return common::Result<JwtClaims>::fail(
            common::ErrorCode::Unauthorized, "Invalid JWT format");
    }

    if (token.find('.', second_dot + 1) != std::string_view::npos ||
        second_dot + 1 >= token.size()) {
        return common::Result<JwtClaims>::fail(
            common::ErrorCode::Unauthorized, "Invalid JWT segment count");
    }

    const std::string_view header_b64 = token.substr(0, first_dot);
    const std::string_view payload_b64 =
        token.substr(first_dot + 1, second_dot - first_dot - 1);
    const std::string_view sig_b64 = token.substr(second_dot + 1);
    const std::string_view signing_input = token.substr(0, second_dot);

    // 1. Decode and verify HMAC-SHA256 signature in constant time BEFORE parsing JSON.
    auto provided_sig_res = common::base64url_decode(sig_b64);
    if (!provided_sig_res || provided_sig_res.value().size() != kHmacSha256Bytes) {
        return common::Result<JwtClaims>::fail(
            common::ErrorCode::Unauthorized, "Invalid JWT signature encoding");
    }

    auto expected_mac_res = compute_hmac_sha256_raw(signing_input);
    if (!expected_mac_res) {
        return common::Result<JwtClaims>::fail(
            expected_mac_res.error().code, expected_mac_res.error().message);
    }

    const auto& provided_sig = provided_sig_res.value();
    const auto& expected_mac = expected_mac_res.value();
    if (CRYPTO_memcmp(provided_sig.data(), expected_mac.data(), kHmacSha256Bytes) != 0) {
        return common::Result<JwtClaims>::fail(
            common::ErrorCode::Unauthorized, "Invalid JWT signature");
    }

    // 2. Parse and strictly validate header ("alg" MUST be "HS256").
    auto header_str_res = common::base64url_decode_to_string(header_b64);
    if (!header_str_res) {
        return common::Result<JwtClaims>::fail(
            common::ErrorCode::Unauthorized, "Invalid JWT header encoding");
    }
    const auto header_json =
        nlohmann::json::parse(header_str_res.value(), nullptr, false);
    if (!header_json.is_object() ||
        header_json.value("alg", "") != "HS256" ||
        header_json.value("typ", "") != "JWT") {
        return common::Result<JwtClaims>::fail(
            common::ErrorCode::Unauthorized, "Unsupported or invalid JWT header");
    }

    // 3. Parse and validate payload claims.
    auto payload_str_res = common::base64url_decode_to_string(payload_b64);
    if (!payload_str_res) {
        return common::Result<JwtClaims>::fail(
            common::ErrorCode::Unauthorized, "Invalid JWT payload encoding");
    }
    const auto payload_json =
        nlohmann::json::parse(payload_str_res.value(), nullptr, false);
    if (!payload_json.is_object()) {
        return common::Result<JwtClaims>::fail(
            common::ErrorCode::Unauthorized, "Malformed JWT payload JSON");
    }

    if (!payload_json.contains("uid") || !payload_json["uid"].is_number_integer() ||
        !payload_json.contains("sub") || !payload_json["sub"].is_string() ||
        !payload_json.contains("usr") || !payload_json["usr"].is_string() ||
        !payload_json.contains("iat") || !payload_json["iat"].is_number_integer() ||
        !payload_json.contains("exp") || !payload_json["exp"].is_number_integer() ||
        !payload_json.contains("jti") || !payload_json["jti"].is_string()) {
        return common::Result<JwtClaims>::fail(
            common::ErrorCode::Unauthorized, "Missing or invalid required JWT claims");
    }

    JwtClaims claims;
    claims.user_id = payload_json["uid"].get<std::int64_t>();
    const std::string sub = payload_json["sub"].get<std::string>();
    claims.username = payload_json["usr"].get<std::string>();
    claims.issued_at = payload_json["iat"].get<std::int64_t>();
    claims.expires_at = payload_json["exp"].get<std::int64_t>();
    claims.jti = payload_json["jti"].get<std::string>();

    if (claims.user_id <= 0 || sub != std::to_string(claims.user_id) ||
        claims.username.empty() || claims.jti.empty() ||
        claims.expires_at <= claims.issued_at) {
        return common::Result<JwtClaims>::fail(
            common::ErrorCode::Unauthorized, "Inconsistent JWT claim values");
    }

    // 4. Enforce server-side expiration (UTC Unix epoch seconds).
    const std::int64_t now = clock_->now_unix_seconds();
    if (now >= claims.expires_at) {
        return common::Result<JwtClaims>::fail(
            common::ErrorCode::TokenExpired, "Session token has expired");
    }

    return common::Result<JwtClaims>::ok(std::move(claims));
}

}  // namespace noteshare::auth
