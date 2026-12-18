#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "noteshare/common/error.hpp"

namespace noteshare::crypto {

/**
 * Overwrites sensitive byte buffers using OpenSSL's OPENSSL_cleanse and clears
 * the container so secret material does not linger in process memory.
 */
void cleanse_bytes(std::vector<std::uint8_t>& buffer) noexcept;
void cleanse_string(std::string& text) noexcept;

/**
 * Interface boundary for CRYPT-01 (Client-side AES-256-GCM encryption/decryption).
 * Server MUST NEVER receive plaintext note contents or unwrapped note keys.
 */
struct EncryptedNotePayload {
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> iv_nonce;   // 12-byte (96-bit) GCM nonce
    std::vector<std::uint8_t> auth_tag;   // 16-byte (128-bit) GCM authentication tag
};

class INoteCryptoEngine {
public:
    virtual ~INoteCryptoEngine() = default;

    virtual common::Result<std::vector<std::uint8_t>> generate_note_key() = 0;

    virtual common::Result<EncryptedNotePayload> encrypt_note(
        const std::vector<std::uint8_t>& plaintext,
        const std::vector<std::uint8_t>& note_key,
        const std::vector<std::uint8_t>& associated_data) = 0;

    virtual common::Result<std::vector<std::uint8_t>> decrypt_note(
        const EncryptedNotePayload& encrypted,
        const std::vector<std::uint8_t>& note_key,
        const std::vector<std::uint8_t>& associated_data) = 0;
};

/**
 * OpenSSL 3.x/4.x AES-256-GCM authenticated encryption engine and NSEC v1
 * binary blob codec matching docs/DESIGN.md Section 4.1 and 4.2:
 *
 *   Magic (4B: "NSEC") | Version (1B: 0x01) | Nonce (12B) | Tag (16B) | Ciphertext (NB)
 */
class AesGcmNoteCryptoEngine final : public INoteCryptoEngine {
public:
    static constexpr std::size_t kKeyBytes = 32;
    static constexpr std::size_t kNonceBytes = 12;
    static constexpr std::size_t kTagBytes = 16;
    static constexpr std::array<std::uint8_t, 4> kBlobMagic = {'N', 'S', 'E', 'C'};
    static constexpr std::uint8_t kBlobVersion = 0x01;
    static constexpr std::size_t kBlobHeaderBytes = 4 + 1 + kNonceBytes + kTagBytes;

    common::Result<std::vector<std::uint8_t>> generate_note_key() override;

    common::Result<EncryptedNotePayload> encrypt_note(
        const std::vector<std::uint8_t>& plaintext,
        const std::vector<std::uint8_t>& note_key,
        const std::vector<std::uint8_t>& associated_data) override;

    common::Result<std::vector<std::uint8_t>> decrypt_note(
        const EncryptedNotePayload& encrypted,
        const std::vector<std::uint8_t>& note_key,
        const std::vector<std::uint8_t>& associated_data) override;

    static common::Result<std::vector<std::uint8_t>> random_bytes(std::size_t count);
    static common::Result<std::string> generate_note_id();

    static std::vector<std::uint8_t> make_note_aad(std::string_view note_id);

    static common::Result<std::vector<std::uint8_t>> pack_encrypted_blob(
        const EncryptedNotePayload& payload);

    static common::Result<EncryptedNotePayload> unpack_encrypted_blob(
        const std::vector<std::uint8_t>& blob);
};

}  // namespace noteshare::crypto
