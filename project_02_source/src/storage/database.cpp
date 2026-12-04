#include "noteshare/storage/database.hpp"

#include <filesystem>

namespace noteshare::storage {

Database::~Database() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (db_ != nullptr) {
        sqlite3_close_v2(db_);
        db_ = nullptr;
    }
}

common::Result<std::shared_ptr<Database>> Database::open(const std::string& db_path) {
    if (db_path.empty()) {
        return common::Result<std::shared_ptr<Database>>::fail(
            common::ErrorCode::InvalidInput, "Database path must not be empty");
    }

    if (db_path != ":memory:") {
        std::error_code ec;
        const std::filesystem::path p(db_path);
        if (p.has_parent_path() && !p.parent_path().empty()) {
            std::filesystem::create_directories(p.parent_path(), ec);
            if (ec) {
                return common::Result<std::shared_ptr<Database>>::fail(
                    common::ErrorCode::StorageError,
                    "Failed to create database parent directory: " + ec.message());
            }
        }
    }

    auto instance = std::make_shared<Database>();
    const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
    const int rc = sqlite3_open_v2(db_path.c_str(), &instance->db_, flags, nullptr);
    if (rc != SQLITE_OK || instance->db_ == nullptr) {
        const std::string err_msg =
            instance->db_ != nullptr ? sqlite3_errmsg(instance->db_) : "Out of memory";
        return common::Result<std::shared_ptr<Database>>::fail(
            common::ErrorCode::StorageError, "Failed to open SQLite database: " + err_msg);
    }

    auto init_res = instance->initialize_pragmas_and_schema();
    if (!init_res) {
        return common::Result<std::shared_ptr<Database>>::fail(
            init_res.error().code, init_res.error().message);
    }

    return common::Result<std::shared_ptr<Database>>::ok(std::move(instance));
}

common::Result<void> Database::exec_sql(const std::string& sql) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (db_ == nullptr) {
        return common::Result<void>::fail(
            common::ErrorCode::StorageError, "Database handle is closed");
    }

    char* err_msg = nullptr;
    const int rc = sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &err_msg);
    if (rc != SQLITE_OK) {
        const std::string detail = err_msg != nullptr ? err_msg : "SQLite execution failed";
        if (err_msg != nullptr) {
            sqlite3_free(err_msg);
        }
        return common::Result<void>::fail(common::ErrorCode::StorageError, detail);
    }
    return common::Result<void>::ok();
}

common::Result<void> Database::initialize_pragmas_and_schema() {
    // Enable foreign keys, busy timeout, and WAL mode (for file-backed DBs).
    auto pragma_res = exec_sql(
        "PRAGMA foreign_keys = ON;"
        "PRAGMA busy_timeout = 5000;"
        "PRAGMA journal_mode = WAL;");
    if (!pragma_res) {
        return pragma_res;
    }

    // Core schema for Auth (users, revoked_tokens) and foreign-key ready tables
    // for Notes (Phong - APP-02) and Share Links (Phuoc - SHARE-02).
    // All timestamp columns store UTC Unix epoch seconds (INTEGER).
    static constexpr const char* kBootstrapSchemaSql = R"SQL(
        CREATE TABLE IF NOT EXISTS users (
            user_id        INTEGER PRIMARY KEY AUTOINCREMENT,
            username       TEXT    NOT NULL UNIQUE COLLATE NOCASE,
            password_hash  BLOB    NOT NULL,
            password_salt  BLOB    NOT NULL,
            kdf_iterations INTEGER NOT NULL,
            created_at     INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS revoked_tokens (
            jti            TEXT    PRIMARY KEY,
            user_id        INTEGER NOT NULL,
            expires_at     INTEGER NOT NULL,
            revoked_at     INTEGER NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires_at
            ON revoked_tokens(expires_at);

        CREATE TABLE IF NOT EXISTS notes (
            note_id            TEXT    PRIMARY KEY,
            owner_user_id      INTEGER NOT NULL,
            original_filename  TEXT    NOT NULL,
            ciphertext_blob    BLOB    NOT NULL,
            iv_nonce           BLOB    NOT NULL,
            auth_tag           BLOB    NOT NULL,
            created_at         INTEGER NOT NULL,
            updated_at         INTEGER NOT NULL,
            FOREIGN KEY (owner_user_id) REFERENCES users(user_id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_notes_owner_user_id
            ON notes(owner_user_id);

        CREATE TABLE IF NOT EXISTS share_links (
            share_id           TEXT    PRIMARY KEY,
            note_id            TEXT    NOT NULL,
            creator_user_id    INTEGER NOT NULL,
            expires_at         INTEGER NOT NULL,
            revoked            INTEGER NOT NULL DEFAULT 0,
            created_at         INTEGER NOT NULL,
            FOREIGN KEY (note_id) REFERENCES notes(note_id) ON DELETE CASCADE,
            FOREIGN KEY (creator_user_id) REFERENCES users(user_id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_share_links_note_id
            ON share_links(note_id);
    )SQL";

    return exec_sql(kBootstrapSchemaSql);
}

}  // namespace noteshare::storage
