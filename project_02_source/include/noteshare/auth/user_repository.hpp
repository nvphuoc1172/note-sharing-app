#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "noteshare/common/error.hpp"
#include "noteshare/crypto/key_manager.hpp"
#include "noteshare/storage/database.hpp"

namespace noteshare::auth {

struct UserRecord {
    std::int64_t user_id = 0;
    std::string username;
    std::vector<std::uint8_t> password_hash;
    std::vector<std::uint8_t> password_salt;
    int kdf_iterations = 0;
    crypto::UserKeyBundle key_bundle;
    std::int64_t created_at = 0;
};

/**
 * SQLite-backed persistence for user accounts and revoked session tokens.
 * Uses bound prepared statements exclusively.
 */
class UserRepository {
public:
    explicit UserRepository(std::shared_ptr<storage::Database> db);

    common::Result<UserRecord> create_user(
        const std::string& username,
        const std::vector<std::uint8_t>& password_hash,
        const std::vector<std::uint8_t>& password_salt,
        int kdf_iterations,
        std::int64_t created_at,
        const crypto::UserKeyBundle& key_bundle = {});

    common::Result<std::optional<UserRecord>> find_by_username(
        const std::string& username);

    common::Result<std::optional<UserRecord>> find_by_id(std::int64_t user_id);

    common::Result<void> revoke_token(
        const std::string& jti,
        std::int64_t user_id,
        std::int64_t expires_at,
        std::int64_t revoked_at);

    common::Result<bool> is_token_revoked(const std::string& jti);

private:
    std::shared_ptr<storage::Database> db_;
};

}  // namespace noteshare::auth
