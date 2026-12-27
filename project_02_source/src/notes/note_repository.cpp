#include "noteshare/notes/note_repository.hpp"

#include <fstream>
#include <utility>

#include "noteshare/crypto/note_crypto.hpp"

namespace noteshare::notes {

namespace {

struct StmtGuard {
    sqlite3_stmt* stmt = nullptr;
    ~StmtGuard() {
        if (stmt != nullptr) {
            sqlite3_finalize(stmt);
        }
    }
};

std::string read_text(sqlite3_stmt* stmt, int col) {
    const unsigned char* ptr = sqlite3_column_text(stmt, col);
    const int len = sqlite3_column_bytes(stmt, col);
    if (ptr == nullptr || len <= 0) {
        return {};
    }
    return std::string(reinterpret_cast<const char*>(ptr), static_cast<std::size_t>(len));
}

std::vector<std::uint8_t> read_blob_col(sqlite3_stmt* stmt, int col) {
    const auto* ptr = static_cast<const std::uint8_t*>(sqlite3_column_blob(stmt, col));
    const int len = sqlite3_column_bytes(stmt, col);
    if (ptr == nullptr || len <= 0) {
        return {};
    }
    return std::vector<std::uint8_t>(ptr, ptr + len);
}

// Removes a staged upload on every early return; harmless once it has been renamed away.
struct StagedFileGuard {
    std::filesystem::path path;
    ~StagedFileGuard() {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }
};

common::Result<void> write_staged_blob(
    const std::filesystem::path& staged_path,
    const std::vector<std::uint8_t>& data) {
    std::error_code ec;
    if (staged_path.has_parent_path() && !staged_path.parent_path().empty()) {
        std::filesystem::create_directories(staged_path.parent_path(), ec);
        if (ec) {
            return common::Result<void>::fail(
                common::ErrorCode::StorageError,
                "Failed to create blobs directory: " + ec.message());
        }
    }

    std::ofstream out(staged_path, std::ios::binary | std::ios::trunc);
    if (!out) {
        return common::Result<void>::fail(
            common::ErrorCode::StorageError, "Failed to open temporary blob file for writing");
    }
    if (!data.empty()) {
        out.write(
            reinterpret_cast<const char*>(data.data()),
            static_cast<std::streamsize>(data.size()));
    }
    out.close();
    if (!out) {
        return common::Result<void>::fail(
            common::ErrorCode::StorageError, "Failed to write encrypted blob to disk");
    }
    return common::Result<void>::ok();
}

}  // namespace

NoteRepository::NoteRepository(
    std::shared_ptr<storage::Database> db,
    std::filesystem::path blobs_dir)
    : db_(std::move(db)), blobs_dir_(std::move(blobs_dir)) {}

common::Result<NoteRecord> NoteRepository::create_note(
    const std::string& note_id,
    std::int64_t owner_user_id,
    const std::string& original_filename,
    std::int64_t file_size,
    const std::optional<std::int64_t>& expires_at,
    const std::vector<std::uint8_t>& owner_wrapped_key,
    const std::vector<std::uint8_t>& encrypted_blob,
    std::int64_t timestamp) {
    if (!db_) {
        return common::Result<NoteRecord>::fail(
            common::ErrorCode::StorageError, "Database is not initialized");
    }

    const std::filesystem::path blob_file = blobs_dir_ / (note_id + ".bin");

    // note_id is chosen by the client, so it may collide with another user's note. Stage the
    // upload under a random name and only publish it once the INSERT has claimed the note_id.
    auto suffix_res = crypto::AesGcmNoteCryptoEngine::generate_note_id();
    if (!suffix_res) {
        return common::Result<NoteRecord>::fail(
            suffix_res.error().code, suffix_res.error().message);
    }
    const StagedFileGuard staged{
        blobs_dir_ / (note_id + "." + suffix_res.value() + ".tmp")};
    auto write_res = write_staged_blob(staged.path, encrypted_blob);
    if (!write_res) {
        return common::Result<NoteRecord>::fail(
            write_res.error().code, write_res.error().message);
    }

    const std::string stored_path = blob_file.generic_string();
    return db_->with_connection([&](sqlite3* conn) -> common::Result<NoteRecord> {
        if (conn == nullptr) {
            return common::Result<NoteRecord>::fail(
                common::ErrorCode::StorageError, "Database connection is closed");
        }

        static constexpr const char* kSql =
            "INSERT INTO notes ("
            "  note_id, owner_user_id, original_filename, blob_path, file_size,"
            "  owner_wrapped_key, expires_at, created_at, updated_at"
            ") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);";

        StmtGuard guard;
        if (sqlite3_prepare_v2(conn, kSql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            return common::Result<NoteRecord>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        sqlite3_bind_text(
            guard.stmt, 1, note_id.c_str(), static_cast<int>(note_id.size()), SQLITE_STATIC);
        sqlite3_bind_int64(guard.stmt, 2, owner_user_id);
        sqlite3_bind_text(
            guard.stmt,
            3,
            original_filename.c_str(),
            static_cast<int>(original_filename.size()),
            SQLITE_STATIC);
        sqlite3_bind_text(
            guard.stmt,
            4,
            stored_path.c_str(),
            static_cast<int>(stored_path.size()),
            SQLITE_STATIC);
        sqlite3_bind_int64(guard.stmt, 5, file_size);
        sqlite3_bind_blob(
            guard.stmt,
            6,
            owner_wrapped_key.data(),
            static_cast<int>(owner_wrapped_key.size()),
            SQLITE_STATIC);
        if (expires_at.has_value()) {
            sqlite3_bind_int64(guard.stmt, 7, *expires_at);
        } else {
            sqlite3_bind_null(guard.stmt, 7);
        }
        sqlite3_bind_int64(guard.stmt, 8, timestamp);
        sqlite3_bind_int64(guard.stmt, 9, timestamp);

        const int rc = sqlite3_step(guard.stmt);
        if (rc == SQLITE_CONSTRAINT) {
            return common::Result<NoteRecord>::fail(
                common::ErrorCode::AlreadyExists, "A note with this note_id already exists");
        }
        if (rc != SQLITE_DONE) {
            return common::Result<NoteRecord>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        // Still holding the connection lock: no reader can see the row before its blob exists.
        std::error_code ec;
        std::filesystem::rename(staged.path, blob_file, ec);
        if (ec) {
            StmtGuard undo;
            if (sqlite3_prepare_v2(
                    conn, "DELETE FROM notes WHERE note_id = ?1;", -1, &undo.stmt, nullptr) ==
                SQLITE_OK) {
                sqlite3_bind_text(
                    undo.stmt, 1, note_id.c_str(), static_cast<int>(note_id.size()), SQLITE_STATIC);
                sqlite3_step(undo.stmt);
            }
            return common::Result<NoteRecord>::fail(
                common::ErrorCode::StorageError,
                "Failed to finalize encrypted blob file: " + ec.message());
        }

        NoteRecord rec;
        rec.summary.note_id = note_id;
        rec.summary.owner_user_id = owner_user_id;
        rec.summary.original_filename = original_filename;
        rec.summary.file_size = file_size;
        rec.summary.expires_at = expires_at;
        rec.summary.created_at = timestamp;
        rec.summary.updated_at = timestamp;
        rec.blob_path = stored_path;
        rec.owner_wrapped_key = owner_wrapped_key;
        return common::Result<NoteRecord>::ok(std::move(rec));
    });
}

common::Result<std::optional<NoteRecord>> NoteRepository::find_by_id(
    const std::string& note_id) {
    if (!db_) {
        return common::Result<std::optional<NoteRecord>>::fail(
            common::ErrorCode::StorageError, "Database is not initialized");
    }

    return db_->with_connection([&](sqlite3* conn) -> common::Result<std::optional<NoteRecord>> {
        if (conn == nullptr) {
            return common::Result<std::optional<NoteRecord>>::fail(
                common::ErrorCode::StorageError, "Database connection is closed");
        }

        static constexpr const char* kSql =
            "SELECT note_id, owner_user_id, original_filename, blob_path, file_size,"
            "       owner_wrapped_key, expires_at, created_at, updated_at "
            "FROM notes WHERE note_id = ?1 LIMIT 1;";

        StmtGuard guard;
        if (sqlite3_prepare_v2(conn, kSql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            return common::Result<std::optional<NoteRecord>>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        sqlite3_bind_text(
            guard.stmt, 1, note_id.c_str(), static_cast<int>(note_id.size()), SQLITE_STATIC);

        const int rc = sqlite3_step(guard.stmt);
        if (rc == SQLITE_ROW) {
            NoteRecord rec;
            rec.summary.note_id = read_text(guard.stmt, 0);
            rec.summary.owner_user_id = sqlite3_column_int64(guard.stmt, 1);
            rec.summary.original_filename = read_text(guard.stmt, 2);
            rec.blob_path = read_text(guard.stmt, 3);
            rec.summary.file_size = sqlite3_column_int64(guard.stmt, 4);
            rec.owner_wrapped_key = read_blob_col(guard.stmt, 5);
            if (sqlite3_column_type(guard.stmt, 6) != SQLITE_NULL) {
                rec.summary.expires_at = sqlite3_column_int64(guard.stmt, 6);
            }
            rec.summary.created_at = sqlite3_column_int64(guard.stmt, 7);
            rec.summary.updated_at = sqlite3_column_int64(guard.stmt, 8);
            return common::Result<std::optional<NoteRecord>>::ok(std::move(rec));
        }
        if (rc == SQLITE_DONE) {
            return common::Result<std::optional<NoteRecord>>::ok(std::nullopt);
        }
        return common::Result<std::optional<NoteRecord>>::fail(
            common::ErrorCode::StorageError, sqlite3_errmsg(conn));
    });
}

common::Result<std::vector<NoteSummary>> NoteRepository::list_by_owner(
    std::int64_t owner_user_id) {
    if (!db_) {
        return common::Result<std::vector<NoteSummary>>::fail(
            common::ErrorCode::StorageError, "Database is not initialized");
    }

    return db_->with_connection([&](sqlite3* conn) -> common::Result<std::vector<NoteSummary>> {
        if (conn == nullptr) {
            return common::Result<std::vector<NoteSummary>>::fail(
                common::ErrorCode::StorageError, "Database connection is closed");
        }

        static constexpr const char* kSql =
            "SELECT note_id, owner_user_id, original_filename, file_size, expires_at,"
            "       created_at, updated_at "
            "FROM notes WHERE owner_user_id = ?1 ORDER BY created_at DESC, note_id ASC;";

        StmtGuard guard;
        if (sqlite3_prepare_v2(conn, kSql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            return common::Result<std::vector<NoteSummary>>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        sqlite3_bind_int64(guard.stmt, 1, owner_user_id);

        std::vector<NoteSummary> items;
        while (true) {
            const int rc = sqlite3_step(guard.stmt);
            if (rc == SQLITE_ROW) {
                NoteSummary s;
                s.note_id = read_text(guard.stmt, 0);
                s.owner_user_id = sqlite3_column_int64(guard.stmt, 1);
                s.original_filename = read_text(guard.stmt, 2);
                s.file_size = sqlite3_column_int64(guard.stmt, 3);
                if (sqlite3_column_type(guard.stmt, 4) != SQLITE_NULL) {
                    s.expires_at = sqlite3_column_int64(guard.stmt, 4);
                }
                s.created_at = sqlite3_column_int64(guard.stmt, 5);
                s.updated_at = sqlite3_column_int64(guard.stmt, 6);
                items.push_back(std::move(s));
            } else if (rc == SQLITE_DONE) {
                break;
            } else {
                return common::Result<std::vector<NoteSummary>>::fail(
                    common::ErrorCode::StorageError, sqlite3_errmsg(conn));
            }
        }
        return common::Result<std::vector<NoteSummary>>::ok(std::move(items));
    });
}

common::Result<std::vector<std::uint8_t>> NoteRepository::read_blob(
    const std::string& blob_path) const {
    std::ifstream in(blob_path, std::ios::binary | std::ios::ate);
    if (!in) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::StorageError, "Encrypted note blob is missing on server");
    }
    const std::streamsize size = in.tellg();
    if (size < 0) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::StorageError, "Failed to determine encrypted blob size");
    }
    in.seekg(0, std::ios::beg);
    std::vector<std::uint8_t> data(static_cast<std::size_t>(size), 0);
    if (size > 0 && !in.read(reinterpret_cast<char*>(data.data()), size)) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::StorageError, "Failed to read encrypted blob from disk");
    }
    return common::Result<std::vector<std::uint8_t>>::ok(std::move(data));
}

common::Result<void> NoteRepository::delete_note(
    const std::string& note_id,
    const std::string& blob_path) {
    if (!db_) {
        return common::Result<void>::fail(
            common::ErrorCode::StorageError, "Database is not initialized");
    }

    auto db_res = db_->with_connection([&](sqlite3* conn) -> common::Result<void> {
        if (conn == nullptr) {
            return common::Result<void>::fail(
                common::ErrorCode::StorageError, "Database connection is closed");
        }

        static constexpr const char* kSql = "DELETE FROM notes WHERE note_id = ?1;";
        StmtGuard guard;
        if (sqlite3_prepare_v2(conn, kSql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            return common::Result<void>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        sqlite3_bind_text(
            guard.stmt, 1, note_id.c_str(), static_cast<int>(note_id.size()), SQLITE_STATIC);

        if (sqlite3_step(guard.stmt) != SQLITE_DONE) {
            return common::Result<void>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }
        return common::Result<void>::ok();
    });

    if (!db_res) {
        return db_res;
    }

    std::error_code ec;
    if (!blob_path.empty() && std::filesystem::exists(blob_path, ec)) {
        std::filesystem::remove(blob_path, ec);
    }
    return common::Result<void>::ok();
}

common::Result<std::size_t> NoteRepository::purge_expired_notes(std::int64_t now_utc) {
    if (!db_) {
        return common::Result<std::size_t>::fail(
            common::ErrorCode::StorageError, "Database is not initialized");
    }

    std::vector<std::string> blob_paths_to_remove;
    auto db_res = db_->with_connection([&](sqlite3* conn) -> common::Result<std::size_t> {
        if (conn == nullptr) {
            return common::Result<std::size_t>::fail(
                common::ErrorCode::StorageError, "Database connection is closed");
        }

        static constexpr const char* kSelectSql =
            "SELECT blob_path FROM notes WHERE expires_at IS NOT NULL AND expires_at <= ?1;";
        {
            StmtGuard sel_guard;
            if (sqlite3_prepare_v2(conn, kSelectSql, -1, &sel_guard.stmt, nullptr) != SQLITE_OK) {
                return common::Result<std::size_t>::fail(
                    common::ErrorCode::StorageError, sqlite3_errmsg(conn));
            }
            sqlite3_bind_int64(sel_guard.stmt, 1, now_utc);
            while (sqlite3_step(sel_guard.stmt) == SQLITE_ROW) {
                blob_paths_to_remove.push_back(read_text(sel_guard.stmt, 0));
            }
        }

        if (blob_paths_to_remove.empty()) {
            return common::Result<std::size_t>::ok(0);
        }

        static constexpr const char* kDeleteSql =
            "DELETE FROM notes WHERE expires_at IS NOT NULL AND expires_at <= ?1;";
        StmtGuard del_guard;
        if (sqlite3_prepare_v2(conn, kDeleteSql, -1, &del_guard.stmt, nullptr) != SQLITE_OK) {
            return common::Result<std::size_t>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }
        sqlite3_bind_int64(del_guard.stmt, 1, now_utc);
        if (sqlite3_step(del_guard.stmt) != SQLITE_DONE) {
            return common::Result<std::size_t>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        return common::Result<std::size_t>::ok(blob_paths_to_remove.size());
    });

    if (!db_res) {
        return db_res;
    }

    std::error_code ec;
    for (const auto& path : blob_paths_to_remove) {
        if (!path.empty() && std::filesystem::exists(path, ec)) {
            std::filesystem::remove(path, ec);
            ec.clear();
        }
    }
    return db_res;
}

}  // namespace noteshare::notes
