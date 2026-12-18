#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "noteshare/common/error.hpp"
#include "noteshare/notes/note_types.hpp"
#include "noteshare/storage/database.hpp"

namespace noteshare::notes {

/**
 * Persists encrypted note metadata in SQLite and opaque encrypted binary
 * blobs on disk under <blobs_dir>/<note_id>.bin (docs/DESIGN.md Section 1 & 6.2).
 */
class NoteRepository {
public:
    NoteRepository(
        std::shared_ptr<storage::Database> db,
        std::filesystem::path blobs_dir);

    const std::filesystem::path& blobs_dir() const noexcept { return blobs_dir_; }

    common::Result<NoteRecord> create_note(
        const std::string& note_id,
        std::int64_t owner_user_id,
        const std::string& original_filename,
        std::int64_t file_size,
        const std::vector<std::uint8_t>& owner_wrapped_key,
        const std::vector<std::uint8_t>& encrypted_blob,
        std::int64_t timestamp);

    common::Result<std::optional<NoteRecord>> find_by_id(const std::string& note_id);

    common::Result<std::vector<NoteSummary>> list_by_owner(std::int64_t owner_user_id);

    common::Result<std::vector<std::uint8_t>> read_blob(const std::string& blob_path) const;

    common::Result<void> delete_note(const std::string& note_id, const std::string& blob_path);

private:
    std::shared_ptr<storage::Database> db_;
    std::filesystem::path blobs_dir_;
};

}  // namespace noteshare::notes
