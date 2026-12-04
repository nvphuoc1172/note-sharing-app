#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "noteshare/common/error.hpp"

namespace noteshare::crypto {

/**
 * Interface boundary reserved for Member 2 (Nhat - CRYPT-01 & CRYPT-02):
 * Client-side AES-256-GCM encryption/decryption and per-note key lifecycle.
 *
 * Server MUST NEVER receive plaintext note contents or unwrapped note keys.
 */
struct EncryptedNotePayload {
    std::vector<std::uint8_t> ciphertext;
    std::vector<std::uint8_t> iv_nonce;   // 12-byte GCM nonce recommended
    std::vector<std::uint8_t> auth_tag;   // 16-byte GCM authentication tag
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

}  // namespace noteshare::crypto
