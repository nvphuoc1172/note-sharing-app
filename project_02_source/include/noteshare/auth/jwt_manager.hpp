#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include "noteshare/common/clock.hpp"
#include "noteshare/common/error.hpp"

namespace noteshare::auth {

/**
 * Validated claims carried inside an HS256 JSON Web Token.
 * All timestamps use UTC Unix epoch seconds (int64_t).
 */
struct JwtClaims {
    std::int64_t user_id = 0;
    std::string username;
    std::int64_t issued_at = 0;
    std::int64_t expires_at = 0;
    std::string jti;
};

struct IssuedJwt {
    std::string token;
    JwtClaims claims;
};

class JwtManager {
public:
    static constexpr std::size_t kMinSecretBytes = 32;
    static constexpr std::int64_t kDefaultTtlSeconds = 3600;  // 1 hour

    JwtManager(
        std::string signing_secret,
        std::int64_t default_ttl_seconds = kDefaultTtlSeconds,
        std::shared_ptr<common::IClock> clock = common::default_system_clock());
    JwtManager(const JwtManager&) = default;
    JwtManager& operator=(const JwtManager&) = default;
    JwtManager(JwtManager&&) noexcept = default;
    JwtManager& operator=(JwtManager&&) noexcept = default;
    ~JwtManager();

    common::Result<IssuedJwt> issue_token(
        std::int64_t user_id,
        const std::string& username,
        std::optional<std::int64_t> ttl_override_seconds = std::nullopt) const;

    common::Result<JwtClaims> verify_token(std::string_view token) const;

private:
    common::Result<std::string> compute_hmac_sha256_raw(
        std::string_view signing_input) const;

    std::string signing_secret_;
    std::int64_t default_ttl_seconds_;
    std::shared_ptr<common::IClock> clock_;
};

}  // namespace noteshare::auth
