#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace noteshare::sharing {

/**
 * Shared metadata contract for ephemeral X25519 Diffie-Hellman note sharing
 * and time-limited revocable URLs (SHARE-01 & SHARE-02).
 * All timestamps use UTC Unix epoch seconds (int64_t).
 */
struct ShareLinkMetadata {
    std::string share_id;
    std::string note_id;
    std::int64_t owner_user_id = 0;
    std::int64_t recipient_user_id = 0;
    std::vector<std::uint8_t> eph_public_key;    // 32-byte ephemeral X25519 public key
    std::vector<std::uint8_t> share_salt;        // 16-byte random HKDF salt
    std::vector<std::uint8_t> wrapped_note_key;  // 60-byte AES-256-GCM wrapped note key
    std::int64_t expires_at = 0;
    std::optional<std::int64_t> revoked_at;
    std::optional<std::int64_t> max_uses;        // std::nullopt = unlimited until expiry
    std::int64_t access_count = 0;
    std::int64_t created_at = 0;
};

struct CreateShareInput {
    std::string note_id;
    std::string recipient_username;
    std::vector<std::uint8_t> eph_public_key;
    std::vector<std::uint8_t> share_salt;
    std::vector<std::uint8_t> wrapped_note_key;
    std::int64_t expires_at = 0;
    std::optional<std::int64_t> max_uses;        // optional positive limit (e.g., 1 for one-time)
};

struct ShareSummary {
    std::string share_id;
    std::string share_path;
    std::string note_id;
    std::string original_filename;
    std::int64_t owner_user_id = 0;
    std::string owner_username;
    std::int64_t recipient_user_id = 0;
    std::string recipient_username;
    std::int64_t expires_at = 0;
    std::optional<std::int64_t> revoked_at;
    std::optional<std::int64_t> max_uses;
    std::int64_t access_count = 0;
    std::int64_t created_at = 0;
    std::string status;  // "active", "expired", "exhausted", or "revoked"
};

struct ShareAccessPayload {
    std::string share_id;
    std::string note_id;
    std::string owner_username;
    std::string recipient_username;
    std::string original_filename;
    std::int64_t file_size = 0;
    std::vector<std::uint8_t> eph_public_key;
    std::vector<std::uint8_t> share_salt;
    std::vector<std::uint8_t> wrapped_note_key;
    std::vector<std::uint8_t> encrypted_blob;
    std::int64_t expires_at = 0;
    std::optional<std::int64_t> max_uses;
    std::int64_t access_count = 0;
    std::int64_t created_at = 0;
};

struct ShareAccessLogEntry {
    std::int64_t log_id = 0;
    std::string share_id;
    std::int64_t accessor_user_id = 0;
    std::string accessor_username;
    std::string outcome;
    std::int64_t accessed_at = 0;
};

}  // namespace noteshare::sharing
