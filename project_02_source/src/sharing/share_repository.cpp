#include "noteshare/sharing/share_repository.hpp"

#include <utility>

namespace noteshare::sharing {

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

ShareLinkMetadata read_share_row(sqlite3_stmt* stmt, int col_offset = 0) {
    ShareLinkMetadata link;
    link.share_id = read_text(stmt, col_offset + 0);
    link.note_id = read_text(stmt, col_offset + 1);
    link.owner_user_id = sqlite3_column_int64(stmt, col_offset + 2);
    link.recipient_user_id = sqlite3_column_int64(stmt, col_offset + 3);
    link.eph_public_key = read_blob_col(stmt, col_offset + 4);
    link.share_salt = read_blob_col(stmt, col_offset + 5);
    link.wrapped_note_key = read_blob_col(stmt, col_offset + 6);
    link.expires_at = sqlite3_column_int64(stmt, col_offset + 7);
    if (sqlite3_column_type(stmt, col_offset + 8) != SQLITE_NULL) {
        link.revoked_at = sqlite3_column_int64(stmt, col_offset + 8);
    }
    if (sqlite3_column_type(stmt, col_offset + 9) != SQLITE_NULL) {
        link.max_uses = sqlite3_column_int64(stmt, col_offset + 9);
    }
    link.access_count = sqlite3_column_int64(stmt, col_offset + 10);
    link.created_at = sqlite3_column_int64(stmt, col_offset + 11);
    return link;
}

}  // namespace

ShareRepository::ShareRepository(std::shared_ptr<storage::Database> db)
    : db_(std::move(db)) {}

common::Result<ShareLinkMetadata> ShareRepository::create_share(const ShareLinkMetadata& link) {
    if (!db_) {
        return common::Result<ShareLinkMetadata>::fail(
            common::ErrorCode::StorageError, "Database is not initialized");
    }

    return db_->with_connection([&](sqlite3* conn) -> common::Result<ShareLinkMetadata> {
        if (conn == nullptr) {
            return common::Result<ShareLinkMetadata>::fail(
                common::ErrorCode::StorageError, "Database connection is closed");
        }

        static constexpr const char* kSql =
            "INSERT INTO share_links ("
            "  share_id, note_id, owner_user_id, recipient_user_id,"
            "  eph_public_key, share_salt, wrapped_note_key,"
            "  expires_at, revoked_at, max_uses, access_count, created_at"
            ") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?10, ?11);";

        StmtGuard guard;
        if (sqlite3_prepare_v2(conn, kSql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            return common::Result<ShareLinkMetadata>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        sqlite3_bind_text(
            guard.stmt,
            1,
            link.share_id.c_str(),
            static_cast<int>(link.share_id.size()),
            SQLITE_STATIC);
        sqlite3_bind_text(
            guard.stmt,
            2,
            link.note_id.c_str(),
            static_cast<int>(link.note_id.size()),
            SQLITE_STATIC);
        sqlite3_bind_int64(guard.stmt, 3, link.owner_user_id);
        sqlite3_bind_int64(guard.stmt, 4, link.recipient_user_id);
        sqlite3_bind_blob(
            guard.stmt,
            5,
            link.eph_public_key.data(),
            static_cast<int>(link.eph_public_key.size()),
            SQLITE_STATIC);
        sqlite3_bind_blob(
            guard.stmt,
            6,
            link.share_salt.data(),
            static_cast<int>(link.share_salt.size()),
            SQLITE_STATIC);
        sqlite3_bind_blob(
            guard.stmt,
            7,
            link.wrapped_note_key.data(),
            static_cast<int>(link.wrapped_note_key.size()),
            SQLITE_STATIC);
        sqlite3_bind_int64(guard.stmt, 8, link.expires_at);
        if (link.max_uses.has_value()) {
            sqlite3_bind_int64(guard.stmt, 9, *link.max_uses);
        } else {
            sqlite3_bind_null(guard.stmt, 9);
        }
        sqlite3_bind_int64(guard.stmt, 10, link.access_count);
        sqlite3_bind_int64(guard.stmt, 11, link.created_at);

        const int rc = sqlite3_step(guard.stmt);
        if (rc == SQLITE_CONSTRAINT) {
            return common::Result<ShareLinkMetadata>::fail(
                common::ErrorCode::AlreadyExists, "Share link constraint violation");
        }
        if (rc != SQLITE_DONE) {
            return common::Result<ShareLinkMetadata>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        return common::Result<ShareLinkMetadata>::ok(link);
    });
}

common::Result<std::optional<ShareLinkMetadata>> ShareRepository::find_by_id(
    const std::string& share_id) {
    if (!db_) {
        return common::Result<std::optional<ShareLinkMetadata>>::fail(
            common::ErrorCode::StorageError, "Database is not initialized");
    }

    return db_->with_connection(
        [&](sqlite3* conn) -> common::Result<std::optional<ShareLinkMetadata>> {
            if (conn == nullptr) {
                return common::Result<std::optional<ShareLinkMetadata>>::fail(
                    common::ErrorCode::StorageError, "Database connection is closed");
            }

            static constexpr const char* kSql =
                "SELECT share_id, note_id, owner_user_id, recipient_user_id,"
                "       eph_public_key, share_salt, wrapped_note_key,"
                "       expires_at, revoked_at, max_uses, access_count, created_at "
                "FROM share_links WHERE share_id = ?1 LIMIT 1;";

            StmtGuard guard;
            if (sqlite3_prepare_v2(conn, kSql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
                return common::Result<std::optional<ShareLinkMetadata>>::fail(
                    common::ErrorCode::StorageError, sqlite3_errmsg(conn));
            }

            sqlite3_bind_text(
                guard.stmt,
                1,
                share_id.c_str(),
                static_cast<int>(share_id.size()),
                SQLITE_STATIC);

            const int rc = sqlite3_step(guard.stmt);
            if (rc == SQLITE_ROW) {
                return common::Result<std::optional<ShareLinkMetadata>>::ok(
                    read_share_row(guard.stmt));
            }
            if (rc == SQLITE_DONE) {
                return common::Result<std::optional<ShareLinkMetadata>>::ok(std::nullopt);
            }
            return common::Result<std::optional<ShareLinkMetadata>>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        });
}

common::Result<std::vector<ShareListRow>> ShareRepository::list_by_owner(
    std::int64_t owner_user_id) {
    if (!db_) {
        return common::Result<std::vector<ShareListRow>>::fail(
            common::ErrorCode::StorageError, "Database is not initialized");
    }

    return db_->with_connection([&](sqlite3* conn) -> common::Result<std::vector<ShareListRow>> {
        if (conn == nullptr) {
            return common::Result<std::vector<ShareListRow>>::fail(
                common::ErrorCode::StorageError, "Database connection is closed");
        }

        static constexpr const char* kSql =
            "SELECT s.share_id, s.note_id, s.owner_user_id, s.recipient_user_id,"
            "       s.eph_public_key, s.share_salt, s.wrapped_note_key,"
            "       s.expires_at, s.revoked_at, s.max_uses, s.access_count, s.created_at,"
            "       n.original_filename, u_owner.username, u_recip.username "
            "FROM share_links s "
            "JOIN notes n ON n.note_id = s.note_id "
            "JOIN users u_owner ON u_owner.user_id = s.owner_user_id "
            "JOIN users u_recip ON u_recip.user_id = s.recipient_user_id "
            "WHERE s.owner_user_id = ?1 "
            "ORDER BY s.created_at DESC, s.share_id ASC;";

        StmtGuard guard;
        if (sqlite3_prepare_v2(conn, kSql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            return common::Result<std::vector<ShareListRow>>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        sqlite3_bind_int64(guard.stmt, 1, owner_user_id);

        std::vector<ShareListRow> rows;
        while (true) {
            const int rc = sqlite3_step(guard.stmt);
            if (rc == SQLITE_ROW) {
                ShareListRow row;
                row.link = read_share_row(guard.stmt, 0);
                row.original_filename = read_text(guard.stmt, 12);
                row.owner_username = read_text(guard.stmt, 13);
                row.recipient_username = read_text(guard.stmt, 14);
                rows.push_back(std::move(row));
            } else if (rc == SQLITE_DONE) {
                break;
            } else {
                return common::Result<std::vector<ShareListRow>>::fail(
                    common::ErrorCode::StorageError, sqlite3_errmsg(conn));
            }
        }
        return common::Result<std::vector<ShareListRow>>::ok(std::move(rows));
    });
}

common::Result<std::vector<ShareListRow>> ShareRepository::list_by_recipient(
    std::int64_t recipient_user_id) {
    if (!db_) {
        return common::Result<std::vector<ShareListRow>>::fail(
            common::ErrorCode::StorageError, "Database is not initialized");
    }

    return db_->with_connection([&](sqlite3* conn) -> common::Result<std::vector<ShareListRow>> {
        if (conn == nullptr) {
            return common::Result<std::vector<ShareListRow>>::fail(
                common::ErrorCode::StorageError, "Database connection is closed");
        }

        static constexpr const char* kSql =
            "SELECT s.share_id, s.note_id, s.owner_user_id, s.recipient_user_id,"
            "       s.eph_public_key, s.share_salt, s.wrapped_note_key,"
            "       s.expires_at, s.revoked_at, s.max_uses, s.access_count, s.created_at,"
            "       n.original_filename, u_owner.username, u_recip.username "
            "FROM share_links s "
            "JOIN notes n ON n.note_id = s.note_id "
            "JOIN users u_owner ON u_owner.user_id = s.owner_user_id "
            "JOIN users u_recip ON u_recip.user_id = s.recipient_user_id "
            "WHERE s.recipient_user_id = ?1 "
            "ORDER BY s.created_at DESC, s.share_id ASC;";

        StmtGuard guard;
        if (sqlite3_prepare_v2(conn, kSql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            return common::Result<std::vector<ShareListRow>>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        sqlite3_bind_int64(guard.stmt, 1, recipient_user_id);

        std::vector<ShareListRow> rows;
        while (true) {
            const int rc = sqlite3_step(guard.stmt);
            if (rc == SQLITE_ROW) {
                ShareListRow row;
                row.link = read_share_row(guard.stmt, 0);
                row.original_filename = read_text(guard.stmt, 12);
                row.owner_username = read_text(guard.stmt, 13);
                row.recipient_username = read_text(guard.stmt, 14);
                rows.push_back(std::move(row));
            } else if (rc == SQLITE_DONE) {
                break;
            } else {
                return common::Result<std::vector<ShareListRow>>::fail(
                    common::ErrorCode::StorageError, sqlite3_errmsg(conn));
            }
        }
        return common::Result<std::vector<ShareListRow>>::ok(std::move(rows));
    });
}

common::Result<std::int64_t> ShareRepository::revoke_share(
    const std::string& share_id,
    std::int64_t revoked_at) {
    if (!db_) {
        return common::Result<std::int64_t>::fail(
            common::ErrorCode::StorageError, "Database is not initialized");
    }

    return db_->with_connection([&](sqlite3* conn) -> common::Result<std::int64_t> {
        if (conn == nullptr) {
            return common::Result<std::int64_t>::fail(
                common::ErrorCode::StorageError, "Database connection is closed");
        }

        static constexpr const char* kSql =
            "UPDATE share_links SET revoked_at = COALESCE(revoked_at, ?1) WHERE share_id = ?2;";
        StmtGuard guard;
        if (sqlite3_prepare_v2(conn, kSql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            return common::Result<std::int64_t>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        sqlite3_bind_int64(guard.stmt, 1, revoked_at);
        sqlite3_bind_text(
            guard.stmt, 2, share_id.c_str(), static_cast<int>(share_id.size()), SQLITE_STATIC);

        if (sqlite3_step(guard.stmt) != SQLITE_DONE) {
            return common::Result<std::int64_t>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }
        return common::Result<std::int64_t>::ok(revoked_at);
    });
}

common::Result<bool> ShareRepository::consume_share_access(
    const std::string& share_id,
    std::int64_t now_utc) {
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
            "UPDATE share_links "
            "SET access_count = access_count + 1 "
            "WHERE share_id = ?1 "
            "  AND revoked_at IS NULL "
            "  AND expires_at > ?2 "
            "  AND (max_uses IS NULL OR access_count < max_uses);";

        StmtGuard guard;
        if (sqlite3_prepare_v2(conn, kSql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            return common::Result<bool>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        sqlite3_bind_text(
            guard.stmt, 1, share_id.c_str(), static_cast<int>(share_id.size()), SQLITE_STATIC);
        sqlite3_bind_int64(guard.stmt, 2, now_utc);

        if (sqlite3_step(guard.stmt) != SQLITE_DONE) {
            return common::Result<bool>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }
        return common::Result<bool>::ok(sqlite3_changes(conn) == 1);
    });
}

common::Result<std::int64_t> ShareRepository::purge_inactive_by_owner(
    std::int64_t owner_user_id,
    std::int64_t now_utc) {
    if (!db_) {
        return common::Result<std::int64_t>::fail(
            common::ErrorCode::StorageError, "Database is not initialized");
    }

    return db_->with_connection([&](sqlite3* conn) -> common::Result<std::int64_t> {
        if (conn == nullptr) {
            return common::Result<std::int64_t>::fail(
                common::ErrorCode::StorageError, "Database connection is closed");
        }

        static constexpr const char* kSql =
            "DELETE FROM share_links "
            "WHERE owner_user_id = ?1 "
            "  AND (revoked_at IS NOT NULL "
            "       OR expires_at <= ?2 "
            "       OR (max_uses IS NOT NULL AND access_count >= max_uses));";

        StmtGuard guard;
        if (sqlite3_prepare_v2(conn, kSql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            return common::Result<std::int64_t>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        sqlite3_bind_int64(guard.stmt, 1, owner_user_id);
        sqlite3_bind_int64(guard.stmt, 2, now_utc);

        if (sqlite3_step(guard.stmt) != SQLITE_DONE) {
            return common::Result<std::int64_t>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }
        return common::Result<std::int64_t>::ok(static_cast<std::int64_t>(sqlite3_changes(conn)));
    });
}

common::Result<void> ShareRepository::record_access_log(
    const std::string& share_id,
    std::int64_t accessor_user_id,
    const std::string& accessor_username,
    const std::string& outcome,
    std::int64_t accessed_at) {
    if (!db_) {
        return common::Result<void>::fail(
            common::ErrorCode::StorageError, "Database is not initialized");
    }

    return db_->with_connection([&](sqlite3* conn) -> common::Result<void> {
        if (conn == nullptr) {
            return common::Result<void>::fail(
                common::ErrorCode::StorageError, "Database connection is closed");
        }

        static constexpr const char* kSql =
            "INSERT INTO share_access_logs ("
            "  share_id, accessor_user_id, accessor_username, outcome, accessed_at"
            ") VALUES (?1, ?2, ?3, ?4, ?5);";

        StmtGuard guard;
        if (sqlite3_prepare_v2(conn, kSql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
            return common::Result<void>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }

        sqlite3_bind_text(
            guard.stmt, 1, share_id.c_str(), static_cast<int>(share_id.size()), SQLITE_STATIC);
        sqlite3_bind_int64(guard.stmt, 2, accessor_user_id);
        sqlite3_bind_text(
            guard.stmt,
            3,
            accessor_username.c_str(),
            static_cast<int>(accessor_username.size()),
            SQLITE_STATIC);
        sqlite3_bind_text(
            guard.stmt, 4, outcome.c_str(), static_cast<int>(outcome.size()), SQLITE_STATIC);
        sqlite3_bind_int64(guard.stmt, 5, accessed_at);

        if (sqlite3_step(guard.stmt) != SQLITE_DONE) {
            return common::Result<void>::fail(
                common::ErrorCode::StorageError, sqlite3_errmsg(conn));
        }
        return common::Result<void>::ok();
    });
}

common::Result<std::vector<ShareAccessLogEntry>> ShareRepository::list_access_logs(
    const std::string& share_id) {
    if (!db_) {
        return common::Result<std::vector<ShareAccessLogEntry>>::fail(
            common::ErrorCode::StorageError, "Database is not initialized");
    }

    return db_->with_connection(
        [&](sqlite3* conn) -> common::Result<std::vector<ShareAccessLogEntry>> {
            if (conn == nullptr) {
                return common::Result<std::vector<ShareAccessLogEntry>>::fail(
                    common::ErrorCode::StorageError, "Database connection is closed");
            }

            static constexpr const char* kSql =
                "SELECT log_id, share_id, accessor_user_id, accessor_username, outcome, accessed_at "
                "FROM share_access_logs "
                "WHERE share_id = ?1 "
                "ORDER BY accessed_at DESC, log_id DESC;";

            StmtGuard guard;
            if (sqlite3_prepare_v2(conn, kSql, -1, &guard.stmt, nullptr) != SQLITE_OK) {
                return common::Result<std::vector<ShareAccessLogEntry>>::fail(
                    common::ErrorCode::StorageError, sqlite3_errmsg(conn));
            }

            sqlite3_bind_text(
                guard.stmt, 1, share_id.c_str(), static_cast<int>(share_id.size()), SQLITE_STATIC);

            std::vector<ShareAccessLogEntry> logs;
            while (true) {
                const int rc = sqlite3_step(guard.stmt);
                if (rc == SQLITE_ROW) {
                    ShareAccessLogEntry entry;
                    entry.log_id = sqlite3_column_int64(guard.stmt, 0);
                    entry.share_id = read_text(guard.stmt, 1);
                    entry.accessor_user_id = sqlite3_column_int64(guard.stmt, 2);
                    entry.accessor_username = read_text(guard.stmt, 3);
                    entry.outcome = read_text(guard.stmt, 4);
                    entry.accessed_at = sqlite3_column_int64(guard.stmt, 5);
                    logs.push_back(std::move(entry));
                } else if (rc == SQLITE_DONE) {
                    break;
                } else {
                    return common::Result<std::vector<ShareAccessLogEntry>>::fail(
                        common::ErrorCode::StorageError, sqlite3_errmsg(conn));
                }
            }
            return common::Result<std::vector<ShareAccessLogEntry>>::ok(std::move(logs));
        });
}

}  // namespace noteshare::sharing
