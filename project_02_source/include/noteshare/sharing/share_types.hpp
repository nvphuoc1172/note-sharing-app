#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace noteshare::sharing {

/**
 * Interface boundary reserved for Member 4 (Phuoc - SHARE-01 & SHARE-02):
 * Ephemeral Diffie-Hellman key exchange and time-limited share URLs.
 *
 * Timestamps use UTC Unix epoch seconds (int64_t).
 */
struct ShareLinkMetadata {
    std::string share_id;
    std::string note_id;
    std::int64_t creator_user_id = 0;
    std::int64_t expires_at = 0;
    bool revoked = false;
    std::int64_t created_at = 0;
};

}  // namespace noteshare::sharing
