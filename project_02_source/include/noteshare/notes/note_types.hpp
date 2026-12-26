#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace noteshare::notes {

/**
 * Shared ownership/metadata contract for encrypted notes (APP-02).
 * Timestamps use UTC Unix epoch seconds (int64_t).
 */
struct NoteSummary {
    std::string note_id;
    std::int64_t owner_user_id = 0;
    std::string original_filename;
    std::int64_t file_size = 0;
    std::optional<std::int64_t> expires_at;  // Optional self-destruct timestamp (UTC seconds)
    std::int64_t created_at = 0;
    std::int64_t updated_at = 0;
};

struct NoteRecord {
    NoteSummary summary;
    std::string blob_path;
    std::vector<std::uint8_t> owner_wrapped_key;
};

struct NoteKeyMetadata {
    NoteSummary summary;
    std::vector<std::uint8_t> owner_wrapped_key;
};

struct UploadNoteInput {
    std::string note_id;
    std::string original_filename;
    std::int64_t file_size = 0;
    std::optional<std::int64_t> expires_at;
    std::vector<std::uint8_t> owner_wrapped_key;
    std::vector<std::uint8_t> encrypted_blob;
};

struct NoteDownloadData {
    NoteSummary summary;
    std::vector<std::uint8_t> owner_wrapped_key;
    std::vector<std::uint8_t> encrypted_blob;
};

}  // namespace noteshare::notes
