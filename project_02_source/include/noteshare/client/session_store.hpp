#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>

#include "noteshare/common/error.hpp"
#include "noteshare/crypto/key_manager.hpp"

namespace noteshare::client {

/**
 * Local CLI session metadata. Never stores plaintext passwords, master_key,
 * or unwrapped private keys on disk; key_bundle only contains kdf_salt,
 * dh_public_key, and master-key-wrapped encrypted_dh_private_key.
 */
struct StoredSession {
    std::string server_url;
    std::int64_t user_id = 0;
    std::string username;
    std::string access_token;
    std::int64_t issued_at = 0;
    std::int64_t expires_at = 0;
    crypto::UserKeyBundle key_bundle;
};

class SessionStore {
public:
    explicit SessionStore(std::filesystem::path session_file_path);

    static common::Result<SessionStore> for_profile(
        const std::string& profile_name,
        const std::filesystem::path& base_dir = ".noteshare");

    const std::filesystem::path& path() const noexcept { return session_file_path_; }

    common::Result<void> save(const StoredSession& session) const;
    common::Result<std::optional<StoredSession>> load() const;
    common::Result<void> clear() const;

private:
    std::filesystem::path session_file_path_;
};

}  // namespace noteshare::client
