#include "noteshare/notes/note_service.hpp"

#include <cstring>
#include <utility>

#include "noteshare/access_control/access_control.hpp"
#include "noteshare/common/encoding.hpp"
#include "noteshare/crypto/key_manager.hpp"
#include "noteshare/crypto/note_crypto.hpp"

namespace noteshare::notes {

namespace {

bool is_lower_hex(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

}  // namespace

NoteService::NoteService(
    std::shared_ptr<NoteRepository> repository,
    std::shared_ptr<common::IClock> clock)
    : repository_(std::move(repository)),
      clock_(clock ? std::move(clock) : common::default_system_clock()) {}

common::Result<void> NoteService::validate_note_id(std::string_view note_id) {
    if (note_id.size() != kNoteIdHexLength) {
        return common::Result<void>::fail(
            common::ErrorCode::InvalidInput,
            "note_id must be a 32-character lowercase hexadecimal string");
    }
    for (char c : note_id) {
        if (!is_lower_hex(c)) {
            return common::Result<void>::fail(
                common::ErrorCode::InvalidInput,
                "note_id must contain only lowercase hex characters [0-9a-f]");
        }
    }
    return common::Result<void>::ok();
}

common::Result<void> NoteService::validate_filename(std::string_view filename) {
    if (filename.empty() || filename.size() > kMaxFilenameLength) {
        return common::Result<void>::fail(
            common::ErrorCode::InvalidInput,
            "original_filename must be between 1 and 255 characters");
    }
    if (filename == "." || filename == "..") {
        return common::Result<void>::fail(
            common::ErrorCode::InvalidInput, "Invalid original_filename");
    }
    if (!common::is_valid_utf8(filename)) {
        return common::Result<void>::fail(
            common::ErrorCode::InvalidInput, "original_filename must be valid UTF-8");
    }
    for (char ch : filename) {
        const auto uc = static_cast<unsigned char>(ch);
        if (uc < 0x20 || uc == 0x7F || ch == '/' || ch == '\\') {
            return common::Result<void>::fail(
                common::ErrorCode::InvalidInput,
                "original_filename must be a plain filename without path separators or control chars");
        }
    }
    return common::Result<void>::ok();
}

common::Result<std::size_t> NoteService::purge_expired_notes() {
    if (!repository_) {
        return common::Result<std::size_t>::fail(
            common::ErrorCode::InternalError, "Note repository is not configured");
    }
    return repository_->purge_expired_notes(clock_->now_unix_seconds());
}

common::Result<NoteSummary> NoteService::upload_note(
    const auth::AuthenticatedPrincipal& actor,
    const UploadNoteInput& input) {
    if (!repository_) {
        return common::Result<NoteSummary>::fail(
            common::ErrorCode::InternalError, "Note repository is not configured");
    }

    auto id_check = validate_note_id(input.note_id);
    if (!id_check) {
        return common::Result<NoteSummary>::fail(id_check.error().code, id_check.error().message);
    }

    auto name_check = validate_filename(input.original_filename);
    if (!name_check) {
        return common::Result<NoteSummary>::fail(
            name_check.error().code, name_check.error().message);
    }

    if (input.file_size < 0) {
        return common::Result<NoteSummary>::fail(
            common::ErrorCode::InvalidInput, "file_size must be non-negative");
    }

    const std::int64_t now = clock_->now_unix_seconds();
    if (input.expires_at.has_value() && *input.expires_at <= now) {
        return common::Result<NoteSummary>::fail(
            common::ErrorCode::InvalidInput,
            "Note expires_at must be strictly in the future (UTC Unix seconds)");
    }

    constexpr std::size_t kExpectedWrappedKeyLen =
        crypto::AesGcmNoteCryptoEngine::kNonceBytes +
        crypto::AesGcmNoteCryptoEngine::kTagBytes +
        crypto::KeyManager::kKeyBytes;
    if (input.owner_wrapped_key.size() != kExpectedWrappedKeyLen) {
        return common::Result<NoteSummary>::fail(
            common::ErrorCode::InvalidInput,
            "owner_wrapped_key must be 60 bytes (nonce + tag + wrapped note key)");
    }

    if (input.encrypted_blob.size() < crypto::AesGcmNoteCryptoEngine::kBlobHeaderBytes ||
        std::memcmp(
            input.encrypted_blob.data(),
            crypto::AesGcmNoteCryptoEngine::kBlobMagic.data(),
            crypto::AesGcmNoteCryptoEngine::kBlobMagic.size()) != 0 ||
        input.encrypted_blob[4] != crypto::AesGcmNoteCryptoEngine::kBlobVersion) {
        return common::Result<NoteSummary>::fail(
            common::ErrorCode::InvalidInput,
            "encrypted_blob must use NSEC v1 binary ciphertext format");
    }

    const std::size_t expected_blob_size =
        crypto::AesGcmNoteCryptoEngine::kBlobHeaderBytes +
        static_cast<std::size_t>(input.file_size);
    if (input.encrypted_blob.size() != expected_blob_size) {
        return common::Result<NoteSummary>::fail(
            common::ErrorCode::InvalidInput,
            "Declared file_size does not match NSEC AES-GCM ciphertext length");
    }

    (void)repository_->purge_expired_notes(now);

    auto created_res = repository_->create_note(
        input.note_id,
        actor.user_id,
        input.original_filename,
        input.file_size,
        input.expires_at,
        input.owner_wrapped_key,
        input.encrypted_blob,
        now);
    if (!created_res) {
        return common::Result<NoteSummary>::fail(
            created_res.error().code, created_res.error().message);
    }
    return common::Result<NoteSummary>::ok(std::move(created_res.value().summary));
}

common::Result<std::vector<NoteSummary>> NoteService::list_notes(
    const auth::AuthenticatedPrincipal& actor) {
    if (!repository_) {
        return common::Result<std::vector<NoteSummary>>::fail(
            common::ErrorCode::InternalError, "Note repository is not configured");
    }
    (void)repository_->purge_expired_notes(clock_->now_unix_seconds());
    return repository_->list_by_owner(actor.user_id);
}

common::Result<NoteKeyMetadata> NoteService::get_note_key_metadata(
    const auth::AuthenticatedPrincipal& actor,
    const std::string& note_id) {
    if (!repository_) {
        return common::Result<NoteKeyMetadata>::fail(
            common::ErrorCode::InternalError, "Note repository is not configured");
    }
    auto id_check = validate_note_id(note_id);
    if (!id_check) {
        return common::Result<NoteKeyMetadata>::fail(
            id_check.error().code, id_check.error().message);
    }

    (void)repository_->purge_expired_notes(clock_->now_unix_seconds());

    auto found_res = repository_->find_by_id(note_id);
    if (!found_res) {
        return common::Result<NoteKeyMetadata>::fail(
            found_res.error().code, found_res.error().message);
    }
    if (!found_res.value().has_value()) {
        return common::Result<NoteKeyMetadata>::fail(
            common::ErrorCode::NotFound, "Note not found (or automatically deleted after expiry)");
    }

    const auto& rec = found_res.value().value();
    auto owner_check = access_control::AccessControl::require_resource_owner(
        actor, rec.summary.owner_user_id, "note");
    if (!owner_check) {
        return common::Result<NoteKeyMetadata>::fail(
            owner_check.error().code, owner_check.error().message);
    }

    NoteKeyMetadata meta;
    meta.summary = rec.summary;
    meta.owner_wrapped_key = rec.owner_wrapped_key;
    return common::Result<NoteKeyMetadata>::ok(std::move(meta));
}

common::Result<NoteDownloadData> NoteService::download_note(
    const auth::AuthenticatedPrincipal& actor,
    const std::string& note_id) {
    if (!repository_) {
        return common::Result<NoteDownloadData>::fail(
            common::ErrorCode::InternalError, "Note repository is not configured");
    }
    auto id_check = validate_note_id(note_id);
    if (!id_check) {
        return common::Result<NoteDownloadData>::fail(
            id_check.error().code, id_check.error().message);
    }

    (void)repository_->purge_expired_notes(clock_->now_unix_seconds());

    auto found_res = repository_->find_by_id(note_id);
    if (!found_res) {
        return common::Result<NoteDownloadData>::fail(
            found_res.error().code, found_res.error().message);
    }
    if (!found_res.value().has_value()) {
        return common::Result<NoteDownloadData>::fail(
            common::ErrorCode::NotFound, "Note not found (or automatically deleted after expiry)");
    }

    const auto& rec = found_res.value().value();
    auto owner_check = access_control::AccessControl::require_resource_owner(
        actor, rec.summary.owner_user_id, "note");
    if (!owner_check) {
        return common::Result<NoteDownloadData>::fail(
            owner_check.error().code, owner_check.error().message);
    }

    auto blob_res = repository_->read_blob(rec.blob_path);
    if (!blob_res) {
        return common::Result<NoteDownloadData>::fail(
            blob_res.error().code, blob_res.error().message);
    }

    NoteDownloadData out;
    out.summary = rec.summary;
    out.owner_wrapped_key = rec.owner_wrapped_key;
    out.encrypted_blob = std::move(blob_res.value());
    return common::Result<NoteDownloadData>::ok(std::move(out));
}

common::Result<void> NoteService::delete_note(
    const auth::AuthenticatedPrincipal& actor,
    const std::string& note_id) {
    if (!repository_) {
        return common::Result<void>::fail(
            common::ErrorCode::InternalError, "Note repository is not configured");
    }
    auto id_check = validate_note_id(note_id);
    if (!id_check) {
        return id_check;
    }

    (void)repository_->purge_expired_notes(clock_->now_unix_seconds());

    auto found_res = repository_->find_by_id(note_id);
    if (!found_res) {
        return common::Result<void>::fail(
            found_res.error().code, found_res.error().message);
    }
    if (!found_res.value().has_value()) {
        return common::Result<void>::fail(common::ErrorCode::NotFound, "Note not found");
    }

    const auto& rec = found_res.value().value();
    auto owner_check = access_control::AccessControl::require_resource_owner(
        actor, rec.summary.owner_user_id, "note");
    if (!owner_check) {
        return owner_check;
    }

    return repository_->delete_note(note_id, rec.blob_path);
}

}  // namespace noteshare::notes
