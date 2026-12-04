#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>

#include "noteshare/common/error.hpp"

namespace noteshare::client {

struct StoredSession {
    std::string server_url;
    std::int64_t user_id = 0;
    std::string username;
    std::string access_token;
    std::int64_t issued_at = 0;
    std::int64_t expires_at = 0;
};

/**
 * Manages local CLI authentication tokens on disk.
 * Supports named profiles (--profile alice / --profile bob) so multiple users
 * can be demonstrated and tested concurrently on a single workstation.
 */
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
