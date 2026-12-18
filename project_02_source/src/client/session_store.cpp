#include "noteshare/client/session_store.hpp"

#include <fstream>
#include <sstream>

#include <nlohmann/json.hpp>

#include "noteshare/common/encoding.hpp"

namespace noteshare::client {

namespace {

bool is_safe_profile_char(unsigned char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '-';
}

}  // namespace

SessionStore::SessionStore(std::filesystem::path session_file_path)
    : session_file_path_(std::move(session_file_path)) {}

common::Result<SessionStore> SessionStore::for_profile(
    const std::string& profile_name,
    const std::filesystem::path& base_dir) {
    if (profile_name.empty() || profile_name.size() > 32) {
        return common::Result<SessionStore>::fail(
            common::ErrorCode::InvalidInput,
            "Profile name must be between 1 and 32 characters");
    }
    for (char ch : profile_name) {
        if (!is_safe_profile_char(static_cast<unsigned char>(ch))) {
            return common::Result<SessionStore>::fail(
                common::ErrorCode::InvalidInput,
                "Profile name may only contain letters, digits, '_', and '-'");
        }
    }

    const std::filesystem::path full_path =
        base_dir / ("session_" + profile_name + ".json");
    return common::Result<SessionStore>::ok(SessionStore(full_path));
}

common::Result<void> SessionStore::save(const StoredSession& session) const {
    std::error_code ec;
    if (session_file_path_.has_parent_path() &&
        !session_file_path_.parent_path().empty()) {
        std::filesystem::create_directories(session_file_path_.parent_path(), ec);
        if (ec) {
            return common::Result<void>::fail(
                common::ErrorCode::StorageError,
                "Failed to create session directory: " + ec.message());
        }
    }

    nlohmann::json doc = {
        {"server_url", session.server_url},
        {"user_id", session.user_id},
        {"username", session.username},
        {"access_token", session.access_token},
        {"issued_at", session.issued_at},
        {"expires_at", session.expires_at},
        {"key_bundle", {
            {"kdf_salt", common::base64url_encode(session.key_bundle.kdf_salt)},
            {"kdf_iterations", session.key_bundle.kdf_iterations},
            {"dh_public_key", common::base64url_encode(session.key_bundle.dh_public_key)},
            {"encrypted_dh_private_key",
             common::base64url_encode(session.key_bundle.encrypted_dh_private_key)}
        }}
    };

    const std::filesystem::path tmp_path =
        session_file_path_.string() + ".tmp";

    {
        std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            return common::Result<void>::fail(
                common::ErrorCode::StorageError,
                "Failed to open temporary session file for writing");
        }
        const std::string serialized = doc.dump(4) + "\n";
        out.write(serialized.data(), static_cast<std::streamsize>(serialized.size()));
        out.flush();
        if (!out) {
            return common::Result<void>::fail(
                common::ErrorCode::StorageError,
                "Failed to flush session file to disk");
        }
    }

    std::filesystem::permissions(
        tmp_path,
        std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
        std::filesystem::perm_options::replace,
        ec);
    ec.clear();

    if (std::filesystem::exists(session_file_path_, ec)) {
        std::filesystem::remove(session_file_path_, ec);
        ec.clear();
    }

    std::filesystem::rename(tmp_path, session_file_path_, ec);
    if (ec) {
        std::error_code cleanup_ec;
        std::filesystem::remove(tmp_path, cleanup_ec);
        return common::Result<void>::fail(
            common::ErrorCode::StorageError,
            "Failed to finalize session file: " + ec.message());
    }

    return common::Result<void>::ok();
}

common::Result<std::optional<StoredSession>> SessionStore::load() const {
    std::error_code ec;
    if (!std::filesystem::exists(session_file_path_, ec)) {
        return common::Result<std::optional<StoredSession>>::ok(std::nullopt);
    }

    std::ifstream in(session_file_path_, std::ios::binary);
    if (!in) {
        return common::Result<std::optional<StoredSession>>::fail(
            common::ErrorCode::StorageError,
            "Unable to open stored session file");
    }

    std::ostringstream buffer;
    buffer << in.rdbuf();
    const auto doc = nlohmann::json::parse(buffer.str(), nullptr, false);
    if (!doc.is_object() ||
        !doc.contains("server_url") || !doc["server_url"].is_string() ||
        !doc.contains("user_id") || !doc["user_id"].is_number_integer() ||
        !doc.contains("username") || !doc["username"].is_string() ||
        !doc.contains("access_token") || !doc["access_token"].is_string() ||
        !doc.contains("issued_at") || !doc["issued_at"].is_number_integer() ||
        !doc.contains("expires_at") || !doc["expires_at"].is_number_integer()) {
        return common::Result<std::optional<StoredSession>>::fail(
            common::ErrorCode::InvalidInput,
            "Stored session file is corrupted or incomplete");
    }

    StoredSession s;
    s.server_url = doc["server_url"].get<std::string>();
    s.user_id = doc["user_id"].get<std::int64_t>();
    s.username = doc["username"].get<std::string>();
    s.access_token = doc["access_token"].get<std::string>();
    s.issued_at = doc["issued_at"].get<std::int64_t>();
    s.expires_at = doc["expires_at"].get<std::int64_t>();

    if (doc.contains("key_bundle") && doc["key_bundle"].is_object()) {
        const auto& kb = doc["key_bundle"];
        auto salt_res = common::base64url_decode(kb.value("kdf_salt", std::string{}));
        auto pub_res = common::base64url_decode(kb.value("dh_public_key", std::string{}));
        auto priv_res =
            common::base64url_decode(kb.value("encrypted_dh_private_key", std::string{}));
        if (!salt_res || !pub_res || !priv_res) {
            return common::Result<std::optional<StoredSession>>::fail(
                common::ErrorCode::InvalidInput,
                "Stored session file contains malformed key_bundle encoding");
        }
        s.key_bundle.kdf_salt = std::move(salt_res.value());
        s.key_bundle.kdf_iterations =
            kb.value("kdf_iterations", crypto::KeyManager::kDefaultKdfIterations);
        s.key_bundle.dh_public_key = std::move(pub_res.value());
        s.key_bundle.encrypted_dh_private_key = std::move(priv_res.value());
    }

    return common::Result<std::optional<StoredSession>>::ok(std::move(s));
}

common::Result<void> SessionStore::clear() const {
    std::error_code ec;
    if (std::filesystem::exists(session_file_path_, ec)) {
        std::filesystem::remove(session_file_path_, ec);
        if (ec) {
            return common::Result<void>::fail(
                common::ErrorCode::StorageError,
                "Failed to remove session file: " + ec.message());
        }
    }
    return common::Result<void>::ok();
}

}  // namespace noteshare::client
