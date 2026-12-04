#include "noteshare/auth/user_repository.hpp"

#include <utility>

namespace noteshare::auth {

namespace {

struct StmtGuard {
    sqlite3_stmt* stmt = nullptr;
    ~StmtGuard() {
        if (stmt != nullptr) {
            sqlite3_finalize(stmt);
        }
    }
};

UserRecord read_user_row(sqlite3_stmt* stmt) {
    UserRecord rec;
    rec.user_id = sqlite3_column_int64(stmt, 0);

    const unsigned char* uname_ptr = sqlite3_column_text(stmt, 1);
    const int uname_len = sqlite3_column_bytes(stmt, 1);
    if (uname_ptr != nullptr && uname_len > 0) {
        rec.username.assign(reinterpret_cast<const char*>(uname_ptr), uname_len);
    }

    const auto* hash_ptr =
        static_cast<const std::uint8_t*>(sqlite3_column_blob(stmt, 2));
    const int hash_len = sqlite3_column_bytes(stmt, 2);
    if (hash_ptr != nullptr && hash_len > 0) {
        rec.password_hash.assign(hash_ptr, hash_ptr + hash_len);
    }

    const auto* salt_ptr =
        static_cast<const std::uint8_t*>(sqlite3_column_blob(stmt, 3));
    const int salt_len = sqlite3_column_bytes(stmt, 3);
    if (salt_ptr != nullptr && salt_len > 0) {
        rec.password_salt.assign(salt_ptr, salt_ptr + salt_len);
    }

    rec.kdf_iterations = sqlite3_column_int(stmt, 4);
    rec.created_at = sqlite3_column_int64(stmt, 5);
    return rec;
}

}  // namespace

UserRepository::UserRepository(std::shared_ptr<storage::Database> db)
    : db_(std::move(db)) {}

common::Result<UserRecord> UserRepository::create_user(
    const std::string& username,
    const std::vector<std::uint8_t>& password_hash,
    const std::vector<std::uint8_t>& password_salt,
    int kdf_iterations,
    std::int64_t created_at) {
    if (!db_) {
        return common::Result<UserRecord>::fail(
            common::ErrorCode::StorageError, "Database is not initialized");
    }

    return db_->with_connection([&](sqlite3* conn) -> common::Result<UserRecord> {
        if (conn == nullptr) {
            return common::Result<UserRecord>::fail(
                common::ErrorCode::StorageError, "Database connection is closed");
        }

        static constexpr const char* kSql =
            "INSERT INTO users (username, password_hash, password_salt, kdf_iterations, created_at) "
            "VALUES (?1, ?2, ?3, ?4, ?5);";

        StmtGuard guard;
        if (sqlite3_prepare_v2(conn, kSql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            return common::Result<UserRecord>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        sqlite3_bind_text(
            guard.stmt, 1, username.c_str(), static_cast<int>(username.size()), SQLITE_STATIC);
        sqlite3_bind_blob(
            guard.stmt,
            2,
            password_hash.data(),
            static_cast<int>(password_hash.size()),
            SQLITE_STATIC);
        sqlite3_bind_blob(
            guard.stmt,
            3,
            password_salt.data(),
            static_cast<int>(password_salt.size()),
            SQLITE_STATIC);
        sqlite3_bind_int(guard.stmt, 4, kdf_iterations);
        sqlite3_bind_int64(guard.stmt, 5, created_at);

        const int step_rc = sqlite3_step(guard.stmt);
        if (step_rc == SQLITE_CONSTRAINT) {
            return common::Result<UserRecord>::fail(
                common::ErrorCode::AlreadyExists, "Username is already registered");
        }
        if (step_rc != SQLITE_DONE) {
            return common::Result<UserRecord>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        UserRecord created;
        created.user_id = sqlite3_last_insert_rowid(conn);
        created.username = username;
        created.password_hash = password_hash;
        created.password_salt = password_salt;
        created.kdf_iterations = kdf_iterations;
        created.created_at = created_at;
        return common::Result<UserRecord>::ok(std::move(created));
    });
}

common::Result<std::optional<UserRecord>> UserRepository::find_by_username(
    const std::string& username) {
    if (!db_) {
        return common::Result<std::optional<UserRecord>>::fail(
            common::ErrorCode::StorageError, "Database is not initialized");
    }

    return db_->with_connection([&](sqlite3* conn) -> common::Result<std::optional<UserRecord>> {
        if (conn == nullptr) {
            return common::Result<std::optional<UserRecord>>::fail(
                common::ErrorCode::StorageError, "Database connection is closed");
        }

        static constexpr const char* kSql =
            "SELECT user_id, username, password_hash, password_salt, kdf_iterations, created_at "
            "FROM users WHERE username = ?1 LIMIT 1;";

        StmtGuard guard;
        if (sqlite3_prepare_v2(conn, kSql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            return common::Result<std::optional<UserRecord>>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        sqlite3_bind_text(
            guard.stmt, 1, username.c_str(), static_cast<int>(username.size()), SQLITE_STATIC);

        const int step_rc = sqlite3_step(guard.stmt);
        if (step_rc == SQLITE_ROW) {
            return common::Result<std::optional<UserRecord>>::ok(read_user_row(guard.stmt));
        }
        if (step_rc == SQLITE_DONE) {
            return common::Result<std::optional<UserRecord>>::ok(std::nullopt);
        }
        return common::Result<std::optional<UserRecord>>::fail(
            common::ErrorCode::StorageError, sqlite3_errmsg(conn));
    });
}

common::Result<std::optional<UserRecord>> UserRepository::find_by_id(std::int64_t user_id) {
    if (!db_) {
        return common::Result<std::optional<UserRecord>>::fail(
            common::ErrorCode::StorageError, "Database is not initialized");
    }

    return db_->with_connection([&](sqlite3* conn) -> common::Result<std::optional<UserRecord>> {
        if (conn == nullptr) {
            return common::Result<std::optional<UserRecord>>::fail(
                common::ErrorCode::StorageError, "Database connection is closed");
        }

        static constexpr const char* kSql =
            "SELECT user_id, username, password_hash, password_salt, kdf_iterations, created_at "
            "FROM users WHERE user_id = ?1 LIMIT 1;";

        StmtGuard guard;
        if (sqlite3_prepare_v2(conn, kSql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            return common::Result<std::optional<UserRecord>>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        sqlite3_bind_int64(guard.stmt, 1, user_id);

        const int step_rc = sqlite3_step(guard.stmt);
        if (step_rc == SQLITE_ROW) {
            return common::Result<std::optional<UserRecord>>::ok(read_user_row(guard.stmt));
        }
        if (step_rc == SQLITE_DONE) {
            return common::Result<std::optional<UserRecord>>::ok(std::nullopt);
        }
        return common::Result<std::optional<UserRecord>>::fail(
            common::ErrorCode::StorageError, sqlite3_errmsg(conn));
    });
}

common::Result<void> UserRepository::revoke_token(
    const std::string& jti,
    std::int64_t user_id,
    std::int64_t expires_at,
    std::int64_t revoked_at) {
    if (!db_) {
        return common::Result<void>::fail(
            common::ErrorCode::StorageError, "Database is not initialized");
    }

    return db_->with_connection([&](sqlite3* conn) -> common::Result<void> {
        if (conn == nullptr) {
            return common::Result<void>::fail(
                common::ErrorCode::StorageError, "Database connection is closed");
        }

        // Opportunistically prune already-expired entries to keep table compact.
        {
            static constexpr const char* kPruneSql =
                "DELETE FROM revoked_tokens WHERE expires_at <= ?1;";
            StmtGuard prune_guard;
            if (sqlite3_prepare_v2(conn, kPruneSql, -1, &prune_guard.stmt, nullptr) == SQLITE_OK) {
                sqlite3_bind_int64(prune_guard.stmt, 1, revoked_at);
                sqlite3_step(prune_guard.stmt);
            }
        }

        static constexpr const char* kInsertSql =
            "INSERT OR IGNORE INTO revoked_tokens (jti, user_id, expires_at, revoked_at) "
            "VALUES (?1, ?2, ?3, ?4);";

        StmtGuard guard;
        if (sqlite3_prepare_v2(conn, kInsertSql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            return common::Result<void>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        sqlite3_bind_text(
            guard.stmt, 1, jti.c_str(), static_cast<int>(jti.size()), SQLITE_STATIC);
        sqlite3_bind_int64(guard.stmt, 2, user_id);
        sqlite3_bind_int64(guard.stmt, 3, expires_at);
        sqlite3_bind_int64(guard.stmt, 4, revoked_at);

        if (sqlite3_step(guard.stmt) != SQLITE_DONE) {
            return common::Result<void>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        return common::Result<void>::ok();
    });
}

common::Result<bool> UserRepository::is_token_revoked(const std::string& jti) {
    if (!db_) {
        return common::Result<bool>::fail(
            common::ErrorCode::StorageError, "Database is not initialized");
    }

    return db_->with_connection([&](sqlite3* conn) -> common::Result<bool> {
        if (conn == nullptr) {
            return common::Result<bool>::fail(
                common::ErrorCode::StorageError, "Database connection is closed");
        }

        static constexpr const char* kSql =
            "SELECT 1 FROM revoked_tokens WHERE jti = ?1 LIMIT 1;";

        StmtGuard guard;
        if (sqlite3_prepare_v2(conn, kSql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            return common::Result<bool>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        sqlite3_bind_text(
            guard.stmt, 1, jti.c_str(), static_cast<int>(jti.size()), SQLITE_STATIC);

        const int step_rc = sqlite3_step(guard.stmt);
        if (step_rc == SQLITE_ROW) {
            return common::Result<bool>::ok(true);
        }
        if (step_rc == SQLITE_DONE) {
            return common::Result<bool>::ok(false);
        }
        return common::Result<bool>::fail(
            common::ErrorCode::StorageError, sqlite3_errmsg(conn));
    });
}

}  // namespace noteshare::auth
