#pragma once

#include <cstdint>
#include <string>

namespace noteshare::notes {

/**
 * Shared ownership/metadata contract between Auth AccessControl (Member 1 - Ha)
 * and Note Storage/API (Member 3 - Phong - APP-02).
 *
 * Timestamps use UTC Unix epoch seconds (int64_t).
 */
struct NoteSummary {
    std::string note_id;
    std::int64_t owner_user_id = 0;
    std::string original_filename;
    std::int64_t created_at = 0;
    std::int64_t updated_at = 0;
};

}  // namespace noteshare::notes
