#include "noteshare/sharing/share_service.hpp"

#include <utility>

#include "noteshare/access_control/access_control.hpp"
#include "noteshare/common/encoding.hpp"
#include "noteshare/common/protocol.hpp"
#include "noteshare/crypto/key_manager.hpp"
#include "noteshare/crypto/note_crypto.hpp"
#include "noteshare/notes/note_service.hpp"
#include "noteshare/sharing/dh_session.hpp"

namespace noteshare::sharing {

namespace {

bool is_safe_share_id(std::string_view share_id) noexcept {
    if (share_id.size() < 16 || share_id.size() > 64) {
        return false;
    }
    for (char c : share_id) {
        const auto uc = static_cast<unsigned char>(c);
        const bool ok = (uc >= 'a' && uc <= 'z') || (uc >= 'A' && uc <= 'Z') ||
                        (uc >= '0' && uc <= '9') || c == '-' || c == '_';
        if (!ok) {
            return false;
        }
    }
    return true;
}

}  // namespace

ShareService::ShareService(
    std::shared_ptr<ShareRepository> share_repo,
    std::shared_ptr<notes::NoteRepository> note_repo,
    std::shared_ptr<auth::UserRepository> user_repo,
    std::shared_ptr<common::IClock> clock)
    : share_repo_(std::move(share_repo)),
      note_repo_(std::move(note_repo)),
      user_repo_(std::move(user_repo)),
      clock_(clock ? std::move(clock) : common::default_system_clock()) {}

std::string ShareService::compute_status(
    const ShareLinkMetadata& link,
    std::int64_t now_utc) const {
    if (link.revoked_at.has_value()) {
        return "revoked";
    }
    if (now_utc >= link.expires_at) {
        return "expired";
    }
    if (link.max_uses.has_value() && link.access_count >= *link.max_uses) {
        return "exhausted";
    }
    return "active";
}

common::Result<ShareSummary> ShareService::create_share(
    const auth::AuthenticatedPrincipal& actor,
    const CreateShareInput& input) {
    if (!share_repo_ || !note_repo_ || !user_repo_) {
        return common::Result<ShareSummary>::fail(
            common::ErrorCode::InternalError, "ShareService dependencies are not configured");
    }

    auto note_id_check = notes::NoteService::validate_note_id(input.note_id);
    if (!note_id_check) {
        return common::Result<ShareSummary>::fail(
            note_id_check.error().code, note_id_check.error().message);
    }

    auto recip_name_check = auth::AuthService::validate_username(input.recipient_username);
    if (!recip_name_check) {
        return common::Result<ShareSummary>::fail(
            recip_name_check.error().code, recip_name_check.error().message);
    }

    constexpr std::size_t kExpectedWrappedKeyLen =
        crypto::AesGcmNoteCryptoEngine::kNonceBytes +
        crypto::AesGcmNoteCryptoEngine::kTagBytes +
        crypto::KeyManager::kKeyBytes;

    if (input.eph_public_key.size() != DhSessionEngine::kX25519KeyBytes ||
        input.share_salt.size() != DhSessionEngine::kShareSaltBytes ||
        input.wrapped_note_key.size() != kExpectedWrappedKeyLen) {
        return common::Result<ShareSummary>::fail(
            common::ErrorCode::InvalidInput,
            "Invalid DH share key lengths (expect 32B eph_public_key, 16B share_salt, 60B wrapped_note_key)");
    }

    const std::int64_t now = clock_->now_unix_seconds();
    if (input.expires_at <= now) {
        return common::Result<ShareSummary>::fail(
            common::ErrorCode::InvalidInput,
            "expires_at must be strictly in the future (UTC Unix seconds)");
    }
    if (input.max_uses.has_value() && *input.max_uses <= 0) {
        return common::Result<ShareSummary>::fail(
            common::ErrorCode::InvalidInput,
            "max_uses must be a positive integer when specified");
    }

    (void)note_repo_->purge_expired_notes(now);

    auto note_res = note_repo_->find_by_id(input.note_id);
    if (!note_res) {
        return common::Result<ShareSummary>::fail(
            note_res.error().code, note_res.error().message);
    }
    if (!note_res.value().has_value()) {
        return common::Result<ShareSummary>::fail(common::ErrorCode::NotFound, "Note not found");
    }

    const auto& note = note_res.value().value();
    auto owner_check = access_control::AccessControl::require_resource_owner(
        actor, note.summary.owner_user_id, "note");
    if (!owner_check) {
        return common::Result<ShareSummary>::fail(
            owner_check.error().code, owner_check.error().message);
    }

    auto recip_res = user_repo_->find_by_username(input.recipient_username);
    if (!recip_res) {
        return common::Result<ShareSummary>::fail(
            recip_res.error().code, recip_res.error().message);
    }
    if (!recip_res.value().has_value()) {
        return common::Result<ShareSummary>::fail(
            common::ErrorCode::NotFound, "Recipient user not found");
    }
    const auto& recipient = recip_res.value().value();
    if (recipient.key_bundle.dh_public_key.size() != DhSessionEngine::kX25519KeyBytes) {
        return common::Result<ShareSummary>::fail(
            common::ErrorCode::InvalidInput,
            "Recipient does not have a registered X25519 public key");
    }

    // Generate 128-bit URL-safe share_id.
    auto id_bytes_res = crypto::AesGcmNoteCryptoEngine::random_bytes(16);
    if (!id_bytes_res) {
        return common::Result<ShareSummary>::fail(
            id_bytes_res.error().code, id_bytes_res.error().message);
    }
    const std::string share_id = common::base64url_encode(id_bytes_res.value());

    ShareLinkMetadata link;
    link.share_id = share_id;
    link.note_id = note.summary.note_id;
    link.owner_user_id = actor.user_id;
    link.recipient_user_id = recipient.user_id;
    link.eph_public_key = input.eph_public_key;
    link.share_salt = input.share_salt;
    link.wrapped_note_key = input.wrapped_note_key;
    link.expires_at = input.expires_at;
    link.max_uses = input.max_uses;
    link.access_count = 0;
    link.created_at = now;

    auto saved_res = share_repo_->create_share(link);
    if (!saved_res) {
        return common::Result<ShareSummary>::fail(
            saved_res.error().code, saved_res.error().message);
    }

    ShareSummary summary;
    summary.share_id = share_id;
    summary.share_path = std::string(common::protocol::kSharesEndpointPrefix) + "/" + share_id;
    summary.note_id = note.summary.note_id;
    summary.original_filename = note.summary.original_filename;
    summary.owner_user_id = actor.user_id;
    summary.owner_username = actor.username;
    summary.recipient_user_id = recipient.user_id;
    summary.recipient_username = recipient.username;
    summary.expires_at = input.expires_at;
    summary.revoked_at = std::nullopt;
    summary.max_uses = input.max_uses;
    summary.access_count = 0;
    summary.created_at = now;
    summary.status = "active";
    return common::Result<ShareSummary>::ok(std::move(summary));
}

common::Result<std::vector<ShareSummary>> ShareService::list_shares(
    const auth::AuthenticatedPrincipal& actor) {
    if (!share_repo_ || !note_repo_) {
        return common::Result<std::vector<ShareSummary>>::fail(
            common::ErrorCode::InternalError, "ShareService dependencies are not configured");
    }

    const std::int64_t now = clock_->now_unix_seconds();
    (void)note_repo_->purge_expired_notes(now);

    auto rows_res = share_repo_->list_by_owner(actor.user_id);
    if (!rows_res) {
        return common::Result<std::vector<ShareSummary>>::fail(
            rows_res.error().code, rows_res.error().message);
    }

    std::vector<ShareSummary> out;
    out.reserve(rows_res.value().size());
    for (const auto& row : rows_res.value()) {
        ShareSummary s;
        s.share_id = row.link.share_id;
        s.share_path =
            std::string(common::protocol::kSharesEndpointPrefix) + "/" + row.link.share_id;
        s.note_id = row.link.note_id;
        s.original_filename = row.original_filename;
        s.owner_user_id = row.link.owner_user_id;
        s.owner_username = row.owner_username;
        s.recipient_user_id = row.link.recipient_user_id;
        s.recipient_username = row.recipient_username;
        s.expires_at = row.link.expires_at;
        s.revoked_at = row.link.revoked_at;
        s.max_uses = row.link.max_uses;
        s.access_count = row.link.access_count;
        s.created_at = row.link.created_at;
        s.status = compute_status(row.link, now);
        out.push_back(std::move(s));
    }
    return common::Result<std::vector<ShareSummary>>::ok(std::move(out));
}

common::Result<std::vector<ShareSummary>> ShareService::list_received_shares(
    const auth::AuthenticatedPrincipal& actor) {
    if (!share_repo_ || !note_repo_) {
        return common::Result<std::vector<ShareSummary>>::fail(
            common::ErrorCode::InternalError, "ShareService dependencies are not configured");
    }

    const std::int64_t now = clock_->now_unix_seconds();
    (void)note_repo_->purge_expired_notes(now);

    auto rows_res = share_repo_->list_by_recipient(actor.user_id);
    if (!rows_res) {
        return common::Result<std::vector<ShareSummary>>::fail(
            rows_res.error().code, rows_res.error().message);
    }

    std::vector<ShareSummary> out;
    out.reserve(rows_res.value().size());
    for (const auto& row : rows_res.value()) {
        ShareSummary s;
        s.share_id = row.link.share_id;
        s.share_path =
            std::string(common::protocol::kSharesEndpointPrefix) + "/" + row.link.share_id;
        s.note_id = row.link.note_id;
        s.original_filename = row.original_filename;
        s.owner_user_id = row.link.owner_user_id;
        s.owner_username = row.owner_username;
        s.recipient_user_id = row.link.recipient_user_id;
        s.recipient_username = row.recipient_username;
        s.expires_at = row.link.expires_at;
        s.revoked_at = row.link.revoked_at;
        s.max_uses = row.link.max_uses;
        s.access_count = row.link.access_count;
        s.created_at = row.link.created_at;
        s.status = compute_status(row.link, now);
        out.push_back(std::move(s));
    }
    return common::Result<std::vector<ShareSummary>>::ok(std::move(out));
}

common::Result<ShareAccessPayload> ShareService::open_share(
    const auth::AuthenticatedPrincipal& actor,
    const std::string& share_id) {
    if (!share_repo_ || !note_repo_ || !user_repo_) {
        return common::Result<ShareAccessPayload>::fail(
            common::ErrorCode::InternalError, "ShareService dependencies are not configured");
    }

    if (!is_safe_share_id(share_id)) {
        return common::Result<ShareAccessPayload>::fail(
            common::ErrorCode::InvalidInput, "Malformed share_id");
    }

    const std::int64_t now = clock_->now_unix_seconds();
    (void)note_repo_->purge_expired_notes(now);

    auto share_res = share_repo_->find_by_id(share_id);
    if (!share_res) {
        return common::Result<ShareAccessPayload>::fail(
            share_res.error().code, share_res.error().message);
    }
    if (!share_res.value().has_value()) {
        return common::Result<ShareAccessPayload>::fail(
            common::ErrorCode::NotFound, "Share link not found");
    }

    const auto& link = share_res.value().value();

    // Enforce designated recipient first so unauthorized users cannot probe link status.
    if (actor.user_id != link.recipient_user_id) {
        (void)share_repo_->record_access_log(
            link.share_id, actor.user_id, actor.username, "denied_forbidden", now);
        return common::Result<ShareAccessPayload>::fail(
            common::ErrorCode::Forbidden,
            "Access denied: this share link is restricted to another recipient");
    }

    if (link.revoked_at.has_value()) {
        (void)share_repo_->record_access_log(
            link.share_id, actor.user_id, actor.username, "denied_revoked", now);
        return common::Result<ShareAccessPayload>::fail(
            common::ErrorCode::LinkExpired, "Share link has been revoked by its owner");
    }

    if (now >= link.expires_at) {
        (void)share_repo_->record_access_log(
            link.share_id, actor.user_id, actor.username, "denied_expired", now);
        return common::Result<ShareAccessPayload>::fail(
            common::ErrorCode::LinkExpired, "Share link has expired");
    }

    if (link.max_uses.has_value() && link.access_count >= *link.max_uses) {
        (void)share_repo_->record_access_log(
            link.share_id, actor.user_id, actor.username, "denied_exhausted", now);
        return common::Result<ShareAccessPayload>::fail(
            common::ErrorCode::LinkExpired,
            "Share link has reached its maximum access count");
    }

    auto note_res = note_repo_->find_by_id(link.note_id);
    if (!note_res) {
        return common::Result<ShareAccessPayload>::fail(
            note_res.error().code, note_res.error().message);
    }
    if (!note_res.value().has_value()) {
        return common::Result<ShareAccessPayload>::fail(
            common::ErrorCode::NotFound, "Shared note no longer exists");
    }
    const auto& note = note_res.value().value();

    // Atomically consume share slot BEFORE reading multi-megabyte blob from disk.
    auto consume_res = share_repo_->consume_share_access(link.share_id, now);
    if (!consume_res) {
        return common::Result<ShareAccessPayload>::fail(
            consume_res.error().code, consume_res.error().message);
    }
    if (!consume_res.value()) {
        (void)share_repo_->record_access_log(
            link.share_id, actor.user_id, actor.username, "denied_unavailable", now);
        return common::Result<ShareAccessPayload>::fail(
            common::ErrorCode::LinkExpired,
            "Share link has expired, been revoked, or reached its maximum access count");
    }

    auto blob_res = note_repo_->read_blob(note.blob_path);
    if (!blob_res) {
        return common::Result<ShareAccessPayload>::fail(
            blob_res.error().code, blob_res.error().message);
    }
    (void)share_repo_->record_access_log(
        link.share_id, actor.user_id, actor.username, "granted", now);

    std::string owner_username;
    auto owner_res = user_repo_->find_by_id(link.owner_user_id);
    if (owner_res && owner_res.value().has_value()) {
        owner_username = owner_res.value()->username;
    }

    ShareAccessPayload payload;
    payload.share_id = link.share_id;
    payload.note_id = link.note_id;
    payload.owner_username = std::move(owner_username);
    payload.recipient_username = actor.username;
    payload.original_filename = note.summary.original_filename;
    payload.file_size = note.summary.file_size;
    payload.eph_public_key = link.eph_public_key;
    payload.share_salt = link.share_salt;
    payload.wrapped_note_key = link.wrapped_note_key;
    payload.encrypted_blob = std::move(blob_res.value());
    payload.expires_at = link.expires_at;
    payload.max_uses = link.max_uses;
    payload.access_count = link.access_count + 1;
    payload.created_at = link.created_at;
    return common::Result<ShareAccessPayload>::ok(std::move(payload));
}

common::Result<std::int64_t> ShareService::revoke_share(
    const auth::AuthenticatedPrincipal& actor,
    const std::string& share_id) {
    if (!share_repo_) {
        return common::Result<std::int64_t>::fail(
            common::ErrorCode::InternalError, "Share repository is not configured");
    }
    if (!is_safe_share_id(share_id)) {
        return common::Result<std::int64_t>::fail(
            common::ErrorCode::InvalidInput, "Malformed share_id");
    }

    auto share_res = share_repo_->find_by_id(share_id);
    if (!share_res) {
        return common::Result<std::int64_t>::fail(
            share_res.error().code, share_res.error().message);
    }
    if (!share_res.value().has_value()) {
        return common::Result<std::int64_t>::fail(
            common::ErrorCode::NotFound, "Share link not found");
    }

    const auto& link = share_res.value().value();
    auto owner_check = access_control::AccessControl::require_resource_owner(
        actor, link.owner_user_id, "share link");
    if (!owner_check) {
        return common::Result<std::int64_t>::fail(
            owner_check.error().code, owner_check.error().message);
    }

    if (link.revoked_at.has_value()) {
        return common::Result<std::int64_t>::ok(*link.revoked_at);
    }
    return share_repo_->revoke_share(share_id, clock_->now_unix_seconds());
}

common::Result<std::int64_t> ShareService::purge_expired_shares(
    const auth::AuthenticatedPrincipal& actor) {
    if (!share_repo_) {
        return common::Result<std::int64_t>::fail(
            common::ErrorCode::InternalError, "Share repository is not configured");
    }
    return share_repo_->purge_inactive_by_owner(actor.user_id, clock_->now_unix_seconds());
}

common::Result<std::vector<ShareAccessLogEntry>> ShareService::list_share_logs(
    const auth::AuthenticatedPrincipal& actor,
    const std::string& share_id) {
    if (!share_repo_) {
        return common::Result<std::vector<ShareAccessLogEntry>>::fail(
            common::ErrorCode::InternalError, "Share repository is not configured");
    }
    if (!is_safe_share_id(share_id)) {
        return common::Result<std::vector<ShareAccessLogEntry>>::fail(
            common::ErrorCode::InvalidInput, "Malformed share_id");
    }

    auto share_res = share_repo_->find_by_id(share_id);
    if (!share_res) {
        return common::Result<std::vector<ShareAccessLogEntry>>::fail(
            share_res.error().code, share_res.error().message);
    }
    if (!share_res.value().has_value()) {
        return common::Result<std::vector<ShareAccessLogEntry>>::fail(
            common::ErrorCode::NotFound, "Share link not found");
    }

    const auto& link = share_res.value().value();
    auto owner_check = access_control::AccessControl::require_resource_owner(
        actor, link.owner_user_id, "share link");
    if (!owner_check) {
        return common::Result<std::vector<ShareAccessLogEntry>>::fail(
            owner_check.error().code, owner_check.error().message);
    }

    return share_repo_->list_access_logs(share_id);
}

}  // namespace noteshare::sharing
