#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <httplib/httplib.h>
#include <nlohmann/json.hpp>

#include "noteshare/auth/auth_service.hpp"
#include "noteshare/common/error.hpp"
#include "noteshare/crypto/key_manager.hpp"
#include "noteshare/notes/note_types.hpp"
#include "noteshare/sharing/share_types.hpp"

namespace noteshare::client {

class ApiClient {
public:
    explicit ApiClient(std::string server_base_url);

    const std::string& server_base_url() const noexcept { return server_base_url_; }

    static httplib::Headers bearer_headers(std::string_view access_token);

    common::Result<bool> health_check() const;

    common::Result<auth::ClientKdfParams> get_kdf_params(
        std::string_view username) const;

    common::Result<auth::PublicUserInfo> register_user(
        std::string_view username,
        std::string_view password,
        const std::optional<crypto::UserKeyBundle>& key_bundle = std::nullopt) const;

    common::Result<auth::AuthSession> login(
        std::string_view username,
        std::string_view password) const;

    common::Result<void> logout(std::string_view access_token) const;

    common::Result<auth::AuthenticatedPrincipal> whoami(
        std::string_view access_token) const;

    common::Result<auth::AuthenticatedPrincipal> get_user_account(
        std::string_view access_token,
        std::int64_t target_user_id) const;

    common::Result<auth::UserPublicKeyInfo> get_user_public_key(
        std::string_view access_token,
        std::string_view target_username) const;

    // Notes CRUD (APP-02): default upload/download use zero-Base64 binary octet-stream
    common::Result<notes::NoteSummary> upload_note(
        std::string_view access_token,
        const notes::UploadNoteInput& input) const;

    common::Result<notes::NoteSummary> upload_note_json(
        std::string_view access_token,
        const notes::UploadNoteInput& input) const;

    common::Result<std::vector<notes::NoteSummary>> list_notes(
        std::string_view access_token) const;

    common::Result<notes::NoteKeyMetadata> get_note_key(
        std::string_view access_token,
        std::string_view note_id) const;

    common::Result<notes::NoteDownloadData> download_note(
        std::string_view access_token,
        std::string_view note_id) const;

    common::Result<notes::NoteDownloadData> download_note_json(
        std::string_view access_token,
        std::string_view note_id) const;

    common::Result<void> delete_note(
        std::string_view access_token,
        std::string_view note_id) const;

    // Shares (SHARE-02)
    common::Result<sharing::ShareSummary> create_share(
        std::string_view access_token,
        const sharing::CreateShareInput& input) const;

    common::Result<std::vector<sharing::ShareSummary>> list_shares(
        std::string_view access_token) const;

    common::Result<std::vector<sharing::ShareSummary>> list_received_shares(
        std::string_view access_token) const;

    common::Result<sharing::ShareAccessPayload> open_share(
        std::string_view access_token,
        std::string_view share_id) const;

    common::Result<std::int64_t> revoke_share(
        std::string_view access_token,
        std::string_view share_id) const;

    common::Result<std::int64_t> purge_expired_shares(
        std::string_view access_token) const;

    common::Result<std::vector<sharing::ShareAccessLogEntry>> list_share_logs(
        std::string_view access_token,
        std::string_view share_id) const;

private:
    common::Result<nlohmann::json> parse_envelope(
        const httplib::Result& res) const;

    std::string server_base_url_;
};

}  // namespace noteshare::client
