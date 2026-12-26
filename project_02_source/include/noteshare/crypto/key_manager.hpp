#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "noteshare/common/error.hpp"
#include "noteshare/crypto/note_crypto.hpp"

namespace noteshare::crypto {

/**
 * Public/encrypted client key material stored on server for multi-session
 * recovery (CRYPT-02). None of these fields contain plaintext keys.
 */
struct UserKeyBundle {
    std::vector<std::uint8_t> kdf_salt;                   // 16-byte random client salt
    int kdf_iterations = 210000;                          // PBKDF2-HMAC-SHA256 iterations
    std::vector<std::uint8_t> dh_public_key;              // 32-byte raw X25519 public key
    std::vector<std::uint8_t> encrypted_dh_private_key;   // AES-256-GCM wrapped 32B privkey
};

/**
 * Split key material derived strictly on the client from the user's password:
 *   master_secret = PBKDF2-HMAC-SHA256(raw_password, kdf_salt, kdf_iterations, 32)
 *   master_key    = HKDF-SHA256(master_secret, kdf_salt, "noteshare-v1:master-key", 32)
 *   auth_key      = HKDF-SHA256(master_secret, kdf_salt, "noteshare-v1:auth-key", 32)
 *
 * Only base64url(auth_key) is sent to the server as authentication credential;
 * master_key never leaves client memory, so the server cannot reconstruct it.
 */
struct DerivedClientKeys {
    std::vector<std::uint8_t> master_key;
    std::string auth_password;

    DerivedClientKeys() = default;
    DerivedClientKeys(const DerivedClientKeys&) = default;
    DerivedClientKeys& operator=(const DerivedClientKeys&) = default;
    DerivedClientKeys(DerivedClientKeys&& other) noexcept = default;
    DerivedClientKeys& operator=(DerivedClientKeys&& other) noexcept = default;
    ~DerivedClientKeys() {
        cleanse_bytes(master_key);
        cleanse_string(auth_password);
    }
};

struct X25519KeyPair {
    std::vector<std::uint8_t> public_key;   // 32 bytes
    std::vector<std::uint8_t> private_key;  // 32 bytes

    X25519KeyPair() = default;
    X25519KeyPair(const X25519KeyPair&) = default;
    X25519KeyPair& operator=(const X25519KeyPair&) = default;
    X25519KeyPair(X25519KeyPair&& other) noexcept = default;
    X25519KeyPair& operator=(X25519KeyPair&& other) noexcept = default;
    ~X25519KeyPair() {
        cleanse_bytes(private_key);
    }
};

struct RegistrationKeyMaterial {
    UserKeyBundle bundle;
    DerivedClientKeys derived;
};

/**
 * Client-side KDF, X25519 key generation, and AES-256-GCM key wrapping (CRYPT-02).
 */
class KeyManager {
public:
    static constexpr std::size_t kSaltBytes = 16;
    static constexpr std::size_t kKeyBytes = 32;
    static constexpr std::size_t kX25519KeyBytes = 32;
    static constexpr int kDefaultKdfIterations = 210000;
    static constexpr int kMinKdfIterations = 10000;
    static constexpr int kMaxKdfIterations = 2000000;

    static common::Result<std::vector<std::uint8_t>> hkdf_sha256(
        const std::vector<std::uint8_t>& ikm,
        const std::vector<std::uint8_t>& salt,
        std::string_view info,
        std::size_t output_len);

    static common::Result<DerivedClientKeys> derive_client_keys(
        std::string_view raw_password,
        const std::vector<std::uint8_t>& kdf_salt,
        int iterations = kDefaultKdfIterations);

    static common::Result<X25519KeyPair> generate_x25519_keypair();

    static common::Result<RegistrationKeyMaterial> create_registration_material(
        std::string_view username,
        std::string_view raw_password,
        int iterations = kDefaultKdfIterations);

    /**
     * Generic AES-256-GCM key wrapping format: nonce(12B) || tag(16B) || ciphertext(len).
     */
    static common::Result<std::vector<std::uint8_t>> wrap_key(
        const std::vector<std::uint8_t>& key_to_wrap,
        const std::vector<std::uint8_t>& wrapping_key,
        std::string_view aad_context);

    static common::Result<std::vector<std::uint8_t>> unwrap_key(
        const std::vector<std::uint8_t>& wrapped_blob,
        const std::vector<std::uint8_t>& wrapping_key,
        std::string_view aad_context);

    static common::Result<std::vector<std::uint8_t>> wrap_note_key_for_owner(
        const std::vector<std::uint8_t>& note_key,
        const std::vector<std::uint8_t>& master_key,
        std::string_view note_id);

    static common::Result<std::vector<std::uint8_t>> unwrap_note_key_for_owner(
        const std::vector<std::uint8_t>& wrapped_note_key,
        const std::vector<std::uint8_t>& master_key,
        std::string_view note_id);

    static common::Result<std::vector<std::uint8_t>> wrap_dh_private_key(
        const std::vector<std::uint8_t>& dh_private_key,
        const std::vector<std::uint8_t>& master_key,
        std::string_view username);

    static common::Result<std::vector<std::uint8_t>> unwrap_dh_private_key(
        const std::vector<std::uint8_t>& encrypted_dh_private_key,
        const std::vector<std::uint8_t>& master_key,
        std::string_view username);

    /**
     * Computes a human-verifiable SHA-256 fingerprint for a 32-byte raw X25519
     * public key using domain separation ("noteshare-v1:x25519-pub:").
     * Format: 8 colon-separated groups of 8 lowercase hex characters (64 hex chars).
     */
    static common::Result<std::string> public_key_fingerprint(
        const std::vector<std::uint8_t>& dh_public_key);

    /**
     * Normalizes a user-supplied fingerprint by removing ':', '-', and ASCII
     * whitespace, lowercasing hex digits, and validating exact 64-char hex length.
     */
    static common::Result<std::string> normalize_fingerprint(std::string_view fingerprint);

    /**
     * Constant-time comparison between a 32-byte X25519 public key and an expected
     * fingerprint string (accepts formatted or raw hex, case-insensitive).
     */
    static common::Result<bool> verify_public_key_fingerprint(
        const std::vector<std::uint8_t>& dh_public_key,
        std::string_view expected_fingerprint);

    static std::string canonical_username(std::string_view username);
};

}  // namespace noteshare::crypto
