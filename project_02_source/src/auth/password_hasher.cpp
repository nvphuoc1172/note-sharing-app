#include "noteshare/auth/password_hasher.hpp"

#include <array>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

namespace noteshare::auth {

PasswordHasher::PasswordHasher(std::string server_pepper, int iterations)
    : server_pepper_(std::move(server_pepper)),
      iterations_(iterations),
      dummy_salt_(kSaltBytes, 0x5A) {
    RAND_bytes(dummy_salt_.data(), static_cast<int>(dummy_salt_.size()));
}

PasswordHasher::~PasswordHasher() {
    if (!server_pepper_.empty()) {
        OPENSSL_cleanse(server_pepper_.data(), server_pepper_.size());
    }
    if (!dummy_salt_.empty()) {
        OPENSSL_cleanse(dummy_salt_.data(), dummy_salt_.size());
    }
}

common::Result<std::vector<std::uint8_t>> PasswordHasher::derive_key(
    std::string_view password,
    const std::vector<std::uint8_t>& salt,
    int iterations) const {
    if (server_pepper_.empty()) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::InternalError,
            "Server password pepper must not be empty");
    }
    if (salt.size() < kSaltBytes || iterations < kMinAllowedIterations) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::InvalidInput,
            "Invalid password salt length or KDF iteration count");
    }

    // Step 1: Pre-hash password with server-side pepper via HMAC-SHA256.
    std::array<unsigned char, EVP_MAX_MD_SIZE> peppered_digest{};
    unsigned int digest_len = 0;
    unsigned char* hmac_res = HMAC(
        EVP_sha256(),
        server_pepper_.data(),
        static_cast<int>(server_pepper_.size()),
        reinterpret_cast<const unsigned char*>(password.data()),
        password.size(),
        peppered_digest.data(),
        &digest_len);

    if (hmac_res == nullptr || digest_len == 0) {
        OPENSSL_cleanse(peppered_digest.data(), peppered_digest.size());
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError, "HMAC-SHA256 peppering failed");
    }

    // Step 2: Stretch with PBKDF2-HMAC-SHA256 and per-user random salt.
    std::vector<std::uint8_t> derived(kHashBytes, 0);
    const int ok = PKCS5_PBKDF2_HMAC(
        reinterpret_cast<const char*>(peppered_digest.data()),
        static_cast<int>(digest_len),
        salt.data(),
        static_cast<int>(salt.size()),
        iterations,
        EVP_sha256(),
        static_cast<int>(derived.size()),
        derived.data());

    OPENSSL_cleanse(peppered_digest.data(), peppered_digest.size());

    if (ok != 1) {
        OPENSSL_cleanse(derived.data(), derived.size());
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError, "PBKDF2-HMAC-SHA256 derivation failed");
    }

    return common::Result<std::vector<std::uint8_t>>::ok(std::move(derived));
}

common::Result<PasswordHashRecord> PasswordHasher::hash_password(
    std::string_view password) const {
    if (iterations_ < kMinAllowedIterations) {
        return common::Result<PasswordHashRecord>::fail(
            common::ErrorCode::InternalError,
            "Configured PBKDF2 iteration count is below security minimum");
    }

    std::vector<std::uint8_t> salt(kSaltBytes, 0);
    if (RAND_bytes(salt.data(), static_cast<int>(salt.size())) != 1) {
        return common::Result<PasswordHashRecord>::fail(
            common::ErrorCode::CryptoError, "CSPRNG failed to generate password salt");
    }

    auto derived_res = derive_key(password, salt, iterations_);
    if (!derived_res) {
        return common::Result<PasswordHashRecord>::fail(
            derived_res.error().code, derived_res.error().message);
    }

    PasswordHashRecord record;
    record.hash = std::move(derived_res.value());
    record.salt = std::move(salt);
    record.iterations = iterations_;
    return common::Result<PasswordHashRecord>::ok(std::move(record));
}

common::Result<bool> PasswordHasher::verify_password(
    std::string_view password,
    const PasswordHashRecord& stored) const {
    if (stored.hash.size() != kHashBytes || stored.salt.size() < kSaltBytes ||
        stored.iterations < kMinAllowedIterations) {
        return common::Result<bool>::fail(
            common::ErrorCode::InvalidInput, "Malformed stored password hash record");
    }

    auto candidate_res = derive_key(password, stored.salt, stored.iterations);
    if (!candidate_res) {
        return common::Result<bool>::fail(
            candidate_res.error().code, candidate_res.error().message);
    }

    auto& candidate = candidate_res.value();
    const bool matches =
        CRYPTO_memcmp(candidate.data(), stored.hash.data(), kHashBytes) == 0;
    OPENSSL_cleanse(candidate.data(), candidate.size());

    return common::Result<bool>::ok(matches);
}

void PasswordHasher::perform_dummy_verify(std::string_view password) const {
    auto res = derive_key(password, dummy_salt_, iterations_);
    if (res) {
        OPENSSL_cleanse(res.value().data(), res.value().size());
    }
}

std::vector<std::uint8_t> PasswordHasher::derive_deterministic_salt(
    std::string_view context,
    std::size_t salt_bytes) const {
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int digest_len = 0;
    unsigned char* ok = HMAC(
        EVP_sha256(),
        server_pepper_.data(),
        static_cast<int>(server_pepper_.size()),
        reinterpret_cast<const unsigned char*>(context.data()),
        context.size(),
        digest.data(),
        &digest_len);
    std::vector<std::uint8_t> out(salt_bytes, 0);
    if (ok != nullptr && digest_len >= salt_bytes) {
        for (std::size_t i = 0; i < salt_bytes; ++i) {
            out[i] = digest[i];
        }
    }
    OPENSSL_cleanse(digest.data(), digest.size());
    return out;
}

}  // namespace noteshare::auth
