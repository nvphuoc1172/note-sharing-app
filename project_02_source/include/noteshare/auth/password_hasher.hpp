#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "noteshare/common/error.hpp"

namespace noteshare::auth {

struct PasswordHashRecord {
    std::vector<std::uint8_t> hash;
    std::vector<std::uint8_t> salt;
    int iterations = 0;
};

/**
 * Password protection using HMAC-SHA256 server-side peppering combined with
 * per-user CSPRNG salt (128-bit) and PBKDF2-HMAC-SHA256 key stretching.
 */
class PasswordHasher {
public:
    static constexpr std::size_t kSaltBytes = 16;
    static constexpr std::size_t kHashBytes = 32;
    static constexpr int kDefaultIterations = 210000;
    static constexpr int kMinAllowedIterations = 10000;

    explicit PasswordHasher(
        std::string server_pepper,
        int iterations = kDefaultIterations);
    PasswordHasher(const PasswordHasher&) = default;
    PasswordHasher& operator=(const PasswordHasher&) = default;
    PasswordHasher(PasswordHasher&&) noexcept = default;
    PasswordHasher& operator=(PasswordHasher&&) noexcept = default;
    ~PasswordHasher();

    common::Result<PasswordHashRecord> hash_password(std::string_view password) const;

    common::Result<bool> verify_password(
        std::string_view password,
        const PasswordHashRecord& stored) const;

    /**
     * Executes a full KDF pass on a dummy salt to equalize response timing
     * when a login attempt references a non-existent username.
     */
    void perform_dummy_verify(std::string_view password) const;

    /**
     * Derives a deterministic pseudo-salt keyed by server_pepper_ for unknown
     * usernames so pre-login KDF salt lookups do not reveal account existence.
     */
    std::vector<std::uint8_t> derive_deterministic_salt(
        std::string_view context,
        std::size_t salt_bytes = kSaltBytes) const;

private:
    common::Result<std::vector<std::uint8_t>> derive_key(
        std::string_view password,
        const std::vector<std::uint8_t>& salt,
        int iterations) const;

    std::string server_pepper_;
    int iterations_;
    std::vector<std::uint8_t> dummy_salt_;
};

}  // namespace noteshare::auth
