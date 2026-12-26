#pragma once

#include <cstddef>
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
        const std::optional<std::int64_t>& expires_at,
        const std::vector<std::uint8_t>& owner_wrapped_key,
        const std::vector<std::uint8_t>& encrypted_blob,
        std::int64_t timestamp);

    common::Result<std::optional<NoteRecord>> find_by_id(const std::string& note_id);

    common::Result<std::vector<NoteSummary>> list_by_owner(std::int64_t owner_user_id);

    common::Result<std::vector<std::uint8_t>> read_blob(const std::string& blob_path) const;

    common::Result<void> delete_note(const std::string& note_id, const std::string& blob_path);

    common::Result<std::size_t> purge_expired_notes(std::int64_t now_utc);

private:
    std::shared_ptr<storage::Database> db_;
    std::filesystem::path blobs_dir_;
};

}  // namespace noteshare::notes
