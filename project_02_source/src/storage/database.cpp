#include "noteshare/storage/database.hpp"

#include <filesystem>
#include <string>

namespace noteshare::storage {

namespace {

bool table_has_column(sqlite3* conn, const char* table, const char* column) {
    const std::string sql = std::string("PRAGMA table_info(") + table + ");";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(conn, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
        return false;
    }
    bool found = false;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const unsigned char* col_name = sqlite3_column_text(stmt, 1);
        if (col_name != nullptr && std::string(reinterpret_cast<const char*>(col_name)) == column) {
            found = true;
            break;
        }
    }
    sqlite3_finalize(stmt);
    return found;
}

}  // namespace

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

    if (db_path != ":memory:") {
        std::error_code perm_ec;
        std::filesystem::permissions(
            db_path,
            std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
            std::filesystem::perm_options::replace,
            perm_ec);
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
    auto pragma_res = exec_sql(
        "PRAGMA foreign_keys = ON;"
        "PRAGMA busy_timeout = 5000;"
        "PRAGMA journal_mode = WAL;"
        "PRAGMA synchronous = NORMAL;"
        "PRAGMA temp_store = MEMORY;");
    if (!pragma_res) {
        return pragma_res;
    }

    // Unified schema aligned with docs/DESIGN.md Section 6.2.
    // All timestamp columns store UTC Unix epoch seconds (INTEGER).
    static constexpr const char* kBootstrapSchemaSql = R"SQL(
        CREATE TABLE IF NOT EXISTS users (
            user_id                  INTEGER PRIMARY KEY AUTOINCREMENT,
            username                 TEXT    NOT NULL UNIQUE COLLATE NOCASE,
            password_hash            BLOB    NOT NULL,
            password_salt            BLOB    NOT NULL,
            kdf_iterations           INTEGER NOT NULL,
            client_kdf_salt          BLOB    NOT NULL DEFAULT X'',
            client_kdf_iterations    INTEGER NOT NULL DEFAULT 210000,
            dh_public_key            BLOB    NOT NULL DEFAULT X'',
            encrypted_dh_private_key BLOB    NOT NULL DEFAULT X'',
            created_at               INTEGER NOT NULL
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
            blob_path          TEXT    NOT NULL,
            file_size          INTEGER NOT NULL,
            owner_wrapped_key  BLOB    NOT NULL,
            expires_at         INTEGER,
            created_at         INTEGER NOT NULL,
            updated_at         INTEGER NOT NULL,
            FOREIGN KEY (owner_user_id) REFERENCES users(user_id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_notes_owner_user_id
            ON notes(owner_user_id);
        CREATE INDEX IF NOT EXISTS idx_notes_expires_at
            ON notes(expires_at);

        CREATE TABLE IF NOT EXISTS share_links (
            share_id           TEXT    PRIMARY KEY,
            note_id            TEXT    NOT NULL,
            owner_user_id      INTEGER NOT NULL,
            recipient_user_id  INTEGER NOT NULL,
            eph_public_key     BLOB    NOT NULL,
            share_salt         BLOB    NOT NULL,
            wrapped_note_key   BLOB    NOT NULL,
            expires_at         INTEGER NOT NULL,
            revoked_at         INTEGER,
            max_uses           INTEGER,
            access_count       INTEGER NOT NULL DEFAULT 0,
            created_at         INTEGER NOT NULL,
            FOREIGN KEY (note_id) REFERENCES notes(note_id) ON DELETE CASCADE,
            FOREIGN KEY (owner_user_id) REFERENCES users(user_id) ON DELETE CASCADE,
            FOREIGN KEY (recipient_user_id) REFERENCES users(user_id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_share_links_note_id
            ON share_links(note_id);
        CREATE INDEX IF NOT EXISTS idx_share_links_owner_user_id
            ON share_links(owner_user_id);
        CREATE INDEX IF NOT EXISTS idx_share_links_recipient_user_id
            ON share_links(recipient_user_id);

        CREATE TABLE IF NOT EXISTS share_access_logs (
            log_id             INTEGER PRIMARY KEY AUTOINCREMENT,
            share_id           TEXT    NOT NULL,
            accessor_user_id   INTEGER NOT NULL,
            accessor_username  TEXT    NOT NULL,
            outcome            TEXT    NOT NULL,
            accessed_at        INTEGER NOT NULL,
            FOREIGN KEY (share_id) REFERENCES share_links(share_id) ON DELETE CASCADE,
            FOREIGN KEY (accessor_user_id) REFERENCES users(user_id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_share_access_logs_share_id
            ON share_access_logs(share_id, accessed_at DESC, log_id DESC);
    )SQL";

    auto create_res = exec_sql(kBootstrapSchemaSql);
    if (!create_res) {
        return create_res;
    }

    // Safe additive migrations when opening a pre-existing Lab02 auth-only SQLite file.
    return with_connection([](sqlite3* conn) -> common::Result<void> {
        const std::pair<const char*, const char*> user_migrations[] = {
            {"client_kdf_salt",
             "ALTER TABLE users ADD COLUMN client_kdf_salt BLOB NOT NULL DEFAULT X'';"},
            {"client_kdf_iterations",
             "ALTER TABLE users ADD COLUMN client_kdf_iterations INTEGER NOT NULL DEFAULT 210000;"},
            {"dh_public_key",
             "ALTER TABLE users ADD COLUMN dh_public_key BLOB NOT NULL DEFAULT X'';"},
            {"encrypted_dh_private_key",
             "ALTER TABLE users ADD COLUMN encrypted_dh_private_key BLOB NOT NULL DEFAULT X'';"},
        };
        for (const auto& [col, sql] : user_migrations) {
            if (!table_has_column(conn, "users", col)) {
                char* err = nullptr;
                if (sqlite3_exec(conn, sql, nullptr, nullptr, &err) != SQLITE_OK) {
                    const std::string msg = err != nullptr ? err : "Schema migration failed";
                    if (err != nullptr) {
                        sqlite3_free(err);
                    }
                    return common::Result<void>::fail(common::ErrorCode::StorageError, msg);
                }
            }
        }

        const std::pair<const char*, const char*> share_migrations[] = {
            {"max_uses",
             "ALTER TABLE share_links ADD COLUMN max_uses INTEGER;"},
            {"access_count",
             "ALTER TABLE share_links ADD COLUMN access_count INTEGER NOT NULL DEFAULT 0;"},
        };
        for (const auto& [col, sql] : share_migrations) {
            if (!table_has_column(conn, "share_links", col)) {
                char* err = nullptr;
                if (sqlite3_exec(conn, sql, nullptr, nullptr, &err) != SQLITE_OK) {
                    const std::string msg = err != nullptr ? err : "Schema migration failed";
                    if (err != nullptr) {
                        sqlite3_free(err);
                    }
                    return common::Result<void>::fail(common::ErrorCode::StorageError, msg);
                }
            }
        }
        if (!table_has_column(conn, "notes", "expires_at")) {
            char* err = nullptr;
            if (sqlite3_exec(
                    conn, "ALTER TABLE notes ADD COLUMN expires_at INTEGER;", nullptr, nullptr, &err) !=
                SQLITE_OK) {
                const std::string msg = err != nullptr ? err : "Schema migration failed";
                if (err != nullptr) {
                    sqlite3_free(err);
                }
                return common::Result<void>::fail(common::ErrorCode::StorageError, msg);
            }
        }
        return common::Result<void>::ok();
    });
}

}  // namespace noteshare::storage
