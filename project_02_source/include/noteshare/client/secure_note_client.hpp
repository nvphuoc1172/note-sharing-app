#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "noteshare/auth/auth_service.hpp"
#include "noteshare/client/api_client.hpp"
#include "noteshare/client/session_store.hpp"
#include "noteshare/common/clock.hpp"
#include "noteshare/common/error.hpp"
#include "noteshare/crypto/key_manager.hpp"
#include "noteshare/notes/note_types.hpp"
#include "noteshare/sharing/share_types.hpp"

namespace noteshare::client {

struct DecryptedNoteResult {
    std::string note_id;
    std::string original_filename;
    std::vector<std::uint8_t> plaintext;
};

struct CreatedShareResult {
    sharing::ShareSummary summary;
    std::string share_url;
    std::string recipient_fingerprint;
};

struct ParsedShareTarget {
    std::string server_url;
    std::string share_id;
};

/**
 * End-to-end client-side zero-knowledge orchestrator combining ApiClient,
 * KeyManager (PBKDF2+HKDF split & X25519), AesGcmNoteCryptoEngine (NSEC v1),
 * and DhSessionEngine (ephemeral X25519 + HKDF-SHA256).
 */
class SecureNoteClient {
public:
    explicit SecureNoteClient(
        std::string server_base_url,
        std::shared_ptr<common::IClock> clock = common::default_system_clock(),
        int client_kdf_iterations = crypto::KeyManager::kDefaultKdfIterations);

    const ApiClient& api() const noexcept { return api_; }

    static common::Result<ParsedShareTarget> parse_share_target(
        std::string_view url_or_id,
        std::string_view fallback_server_url);

    common::Result<auth::PublicUserInfo> register_account(
        std::string_view username,
        std::string_view raw_password) const;

    common::Result<StoredSession> login_account(
        std::string_view username,
        std::string_view raw_password) const;

    common::Result<notes::NoteSummary> upload_note_bytes(
        const StoredSession& session,
        std::string_view raw_password,
        std::string_view original_filename,
        const std::vector<std::uint8_t>& plaintext,
        std::optional<std::int64_t> ttl_seconds = std::nullopt) const;

    common::Result<notes::NoteSummary> upload_note_file(
        const StoredSession& session,
        std::string_view raw_password,
        const std::filesystem::path& file_path,
        std::optional<std::int64_t> ttl_seconds = std::nullopt) const;

    common::Result<DecryptedNoteResult> download_note_bytes(
        const StoredSession& session,
        std::string_view raw_password,
        std::string_view note_id) const;

    common::Result<notes::NoteSummary> download_note_to_file(
        const StoredSession& session,
        std::string_view raw_password,
        std::string_view note_id,
        const std::filesystem::path& out_path) const;

    common::Result<CreatedShareResult> share_note(
        const StoredSession& session,
        std::string_view raw_password,
        std::string_view note_id,
        std::string_view recipient_username,
        std::int64_t ttl_seconds,
        std::optional<std::int64_t> max_uses = std::nullopt,
        std::optional<std::string_view> expected_recipient_fingerprint = std::nullopt) const;

    common::Result<DecryptedNoteResult> open_shared_note_bytes(
        const StoredSession& session,
        std::string_view raw_password,
        std::string_view share_url_or_id) const;

    common::Result<DecryptedNoteResult> open_shared_note_to_file(
        const StoredSession& session,
        std::string_view raw_password,
        std::string_view share_url_or_id,
        const std::filesystem::path& out_path) const;

private:
    static common::Result<std::vector<std::uint8_t>> read_file_bytes(
        const std::filesystem::path& path);
    static common::Result<void> write_file_atomic(
        const std::filesystem::path& path,
        const std::vector<std::uint8_t>& data);

    ApiClient api_;
    std::shared_ptr<common::IClock> clock_;
    int client_kdf_iterations_;
};

}  // namespace noteshare::client
