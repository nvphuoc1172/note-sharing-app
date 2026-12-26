#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "noteshare/common/error.hpp"

namespace noteshare::sharing {

struct WrappedShareKeyBundle {
    std::vector<std::uint8_t> eph_public_key;    // 32-byte ephemeral X25519 public key
    std::vector<std::uint8_t> share_salt;        // 16-byte random HKDF salt
    std::vector<std::uint8_t> wrapped_note_key;  // 60-byte AES-256-GCM wrapped note key
};

/**
 * Ephemeral X25519 Diffie-Hellman + HKDF-SHA256 + AES-256-GCM session-key
 * engine (SHARE-01). All ephemeral private keys, raw shared secrets, and
 * derived session keys are cleansed immediately via OPENSSL_cleanse.
 */
class DhSessionEngine {
public:
    static constexpr std::size_t kX25519KeyBytes = 32;
    static constexpr std::size_t kShareSaltBytes = 16;
    static constexpr std::size_t kSessionKeyBytes = 32;

    static std::string make_share_context(
        std::string_view note_id,
        std::string_view recipient_username);

    static common::Result<std::vector<std::uint8_t>> compute_x25519_shared_secret(
        const std::vector<std::uint8_t>& my_private_key,
        const std::vector<std::uint8_t>& peer_public_key);

    static common::Result<std::vector<std::uint8_t>> derive_session_key(
        const std::vector<std::uint8_t>& shared_secret,
        const std::vector<std::uint8_t>& share_salt,
        std::string_view note_id,
        std::string_view recipient_username);

    static common::Result<WrappedShareKeyBundle> wrap_note_key_for_recipient(
        const std::vector<std::uint8_t>& note_key,
        const std::vector<std::uint8_t>& recipient_dh_public_key,
        std::string_view note_id,
        std::string_view recipient_username);

    static common::Result<std::vector<std::uint8_t>> unwrap_note_key_as_recipient(
        const WrappedShareKeyBundle& bundle,
        const std::vector<std::uint8_t>& recipient_dh_private_key,
        std::string_view note_id,
        std::string_view recipient_username);

    static std::string make_mutual_share_context(
        std::string_view note_id,
        std::string_view sender_username,
        std::string_view recipient_username,
        const std::vector<std::uint8_t>& eph_public_key,
        const std::vector<std::uint8_t>& sender_dh_public_key,
        const std::vector<std::uint8_t>& recipient_dh_public_key);

    static common::Result<WrappedShareKeyBundle> wrap_note_key_mutual(
        const std::vector<std::uint8_t>& note_key,
        const std::vector<std::uint8_t>& sender_dh_private_key,
        const std::vector<std::uint8_t>& sender_dh_public_key,
        const std::vector<std::uint8_t>& recipient_dh_public_key,
        std::string_view note_id,
        std::string_view sender_username,
        std::string_view recipient_username);

    static common::Result<std::vector<std::uint8_t>> unwrap_note_key_mutual(
        const WrappedShareKeyBundle& bundle,
        const std::vector<std::uint8_t>& sender_dh_public_key,
        const std::vector<std::uint8_t>& recipient_dh_private_key,
        const std::vector<std::uint8_t>& recipient_dh_public_key,
        std::string_view note_id,
        std::string_view sender_username,
        std::string_view recipient_username);
};

}  // namespace noteshare::sharing
