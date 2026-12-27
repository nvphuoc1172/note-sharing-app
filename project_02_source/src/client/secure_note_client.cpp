#include "noteshare/client/secure_note_client.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <utility>

#include "noteshare/common/protocol.hpp"
#include "noteshare/crypto/note_crypto.hpp"
#include "noteshare/sharing/dh_session.hpp"

namespace noteshare::client {

namespace {

common::Result<crypto::DerivedClientKeys> derive_session_keys(
    const StoredSession& session,
    std::string_view raw_password) {
    if (session.key_bundle.kdf_salt.size() != crypto::KeyManager::kSaltBytes) {
        return common::Result<crypto::DerivedClientKeys>::fail(
            common::ErrorCode::InvalidInput,
            "Active session does not include client KDF metadata; re-login with a key-enabled account");
    }
    return crypto::KeyManager::derive_client_keys(
        raw_password, session.key_bundle.kdf_salt, session.key_bundle.kdf_iterations);
}

// Canonical "scheme://host:port" text so equivalent spellings of one server compare equal.
std::string canonical_origin(std::string_view url) {
    std::string out(url);
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    while (!out.empty() && out.back() == '/') {
        out.pop_back();
    }
    if (out.find("://") == std::string::npos) {
        out.insert(0, "http://");
    }
    const std::string default_port = out.rfind("https://", 0) == 0 ? ":443" : ":80";
    if (out.size() > default_port.size() &&
        out.compare(out.size() - default_port.size(), default_port.size(), default_port) == 0) {
        out.resize(out.size() - default_port.size());
    }
    return out;
}

}  // namespace

SecureNoteClient::SecureNoteClient(
    std::string server_base_url,
    std::shared_ptr<common::IClock> clock,
    int client_kdf_iterations)
    : api_(std::move(server_base_url)),
      clock_(clock ? std::move(clock) : common::default_system_clock()),
      client_kdf_iterations_(client_kdf_iterations) {}

common::Result<ParsedShareTarget> SecureNoteClient::parse_share_target(
    std::string_view url_or_id,
    std::string_view fallback_server_url) {
    if (url_or_id.empty()) {
        return common::Result<ParsedShareTarget>::fail(
            common::ErrorCode::InvalidInput, "Share URL or share_id must not be empty");
    }

    const std::string input(url_or_id);
    const std::string shares_marker = std::string(common::protocol::kSharesEndpointPrefix) + "/";
    const auto marker_pos = input.find(shares_marker);

    ParsedShareTarget out;
    if (marker_pos != std::string::npos) {
        std::string prefix = input.substr(0, marker_pos);
        out.share_id = input.substr(marker_pos + shares_marker.size());
        while (!out.share_id.empty() && out.share_id.back() == '/') {
            out.share_id.pop_back();
        }
        out.server_url = prefix.empty() ? std::string(fallback_server_url) : std::move(prefix);
    } else if (input.find("://") != std::string::npos) {
        return common::Result<ParsedShareTarget>::fail(
            common::ErrorCode::InvalidInput,
            "Unrecognized share URL format (expected http://<host>:<port>/api/v1/shares/<id>)");
    } else {
        out.server_url = std::string(fallback_server_url);
        out.share_id = input;
    }

    if (out.share_id.empty() || out.share_id.find('/') != std::string::npos) {
        return common::Result<ParsedShareTarget>::fail(
            common::ErrorCode::InvalidInput, "Invalid share_id in share URL");
    }
    return common::Result<ParsedShareTarget>::ok(std::move(out));
}

common::Result<std::vector<std::uint8_t>> SecureNoteClient::read_file_bytes(
    const std::filesystem::path& path) {
    std::error_code ec;
    if (!std::filesystem::exists(path, ec) || !std::filesystem::is_regular_file(path, ec)) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::NotFound,
            "Input file does not exist or is not a regular file: " + path.generic_string());
    }

    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::StorageError,
            "Failed to open input file: " + path.generic_string());
    }
    const std::streamsize size = in.tellg();
    if (size < 0) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::StorageError, "Failed to read input file size");
    }
    in.seekg(0, std::ios::beg);
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size), 0);
    if (size > 0 && !in.read(reinterpret_cast<char*>(bytes.data()), size)) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::StorageError, "Failed to read input file bytes");
    }
    return common::Result<std::vector<std::uint8_t>>::ok(std::move(bytes));
}

common::Result<void> SecureNoteClient::write_file_atomic(
    const std::filesystem::path& path,
    const std::vector<std::uint8_t>& data) {
    std::error_code ec;
    if (path.has_parent_path() && !path.parent_path().empty()) {
        std::filesystem::create_directories(path.parent_path(), ec);
        if (ec) {
            return common::Result<void>::fail(
                common::ErrorCode::StorageError,
                "Failed to create output directory: " + ec.message());
        }
    }

    const std::filesystem::path tmp_path = path.string() + ".tmp";
    {
        std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            return common::Result<void>::fail(
                common::ErrorCode::StorageError,
                "Failed to open output file for writing: " + path.generic_string());
        }
        if (!data.empty()) {
            out.write(
                reinterpret_cast<const char*>(data.data()),
                static_cast<std::streamsize>(data.size()));
        }
        out.flush();
        if (!out) {
            return common::Result<void>::fail(
                common::ErrorCode::StorageError, "Failed to flush output file");
        }
    }

    if (std::filesystem::exists(path, ec)) {
        std::filesystem::remove(path, ec);
        ec.clear();
    }
    std::filesystem::rename(tmp_path, path, ec);
    if (ec) {
        std::error_code cleanup_ec;
        std::filesystem::remove(tmp_path, cleanup_ec);
        return common::Result<void>::fail(
            common::ErrorCode::StorageError,
            "Failed to finalize output file: " + ec.message());
    }
    return common::Result<void>::ok();
}

common::Result<auth::PublicUserInfo> SecureNoteClient::register_account(
    std::string_view username,
    std::string_view raw_password) const {
    auto uname_check = auth::AuthService::validate_username(username);
    if (!uname_check) {
        return common::Result<auth::PublicUserInfo>::fail(
            uname_check.error().code, uname_check.error().message);
    }
    auto pwd_check = auth::AuthService::validate_password(raw_password);
    if (!pwd_check) {
        return common::Result<auth::PublicUserInfo>::fail(
            pwd_check.error().code, pwd_check.error().message);
    }

    auto mat_res = crypto::KeyManager::create_registration_material(
        username, raw_password, client_kdf_iterations_);
    if (!mat_res) {
        return common::Result<auth::PublicUserInfo>::fail(
            mat_res.error().code, mat_res.error().message);
    }

    return api_.register_user(
        username, mat_res.value().derived.auth_password, mat_res.value().bundle);
}

common::Result<StoredSession> SecureNoteClient::login_account(
    std::string_view username,
    std::string_view raw_password) const {
    auto params_res = api_.get_kdf_params(username);
    if (!params_res) {
        return common::Result<StoredSession>::fail(
            params_res.error().code, params_res.error().message);
    }

    auto derived_res = crypto::KeyManager::derive_client_keys(
        raw_password, params_res.value().kdf_salt, params_res.value().kdf_iterations);
    if (!derived_res) {
        return common::Result<StoredSession>::fail(
            derived_res.error().code, derived_res.error().message);
    }

    auto login_res = api_.login(username, derived_res.value().auth_password);
    if (!login_res) {
        return common::Result<StoredSession>::fail(
            login_res.error().code, login_res.error().message);
    }

    const auto& auth_session = login_res.value();
    if (!auth_session.key_bundle.encrypted_dh_private_key.empty()) {
        auto priv_check = crypto::KeyManager::unwrap_dh_private_key(
            auth_session.key_bundle.encrypted_dh_private_key,
            derived_res.value().master_key,
            auth_session.user.username);
        if (!priv_check) {
            return common::Result<StoredSession>::fail(
                common::ErrorCode::CryptoError,
                "Failed to verify local key bundle decryption after login");
        }
        crypto::cleanse_bytes(priv_check.value());
    }

    StoredSession stored;
    stored.server_url = api_.server_base_url();
    stored.user_id = auth_session.user.user_id;
    stored.username = auth_session.user.username;
    stored.access_token = auth_session.access_token;
    stored.issued_at = auth_session.issued_at;
    stored.expires_at = auth_session.expires_at;
    stored.key_bundle = auth_session.key_bundle;
    return common::Result<StoredSession>::ok(std::move(stored));
}

common::Result<notes::NoteSummary> SecureNoteClient::upload_note_bytes(
    const StoredSession& session,
    std::string_view raw_password,
    std::string_view original_filename,
    const std::vector<std::uint8_t>& plaintext,
    std::optional<std::int64_t> ttl_seconds) const {
    if (ttl_seconds.has_value() && *ttl_seconds <= 0) {
        return common::Result<notes::NoteSummary>::fail(
            common::ErrorCode::InvalidInput, "Note TTL must be a positive number of seconds");
    }

    auto keys_res = derive_session_keys(session, raw_password);
    if (!keys_res) {
        return common::Result<notes::NoteSummary>::fail(
            keys_res.error().code, keys_res.error().message);
    }

    auto note_id_res = crypto::AesGcmNoteCryptoEngine::generate_note_id();
    if (!note_id_res) {
        return common::Result<notes::NoteSummary>::fail(
            note_id_res.error().code, note_id_res.error().message);
    }

    crypto::AesGcmNoteCryptoEngine engine;
    auto note_key_res = engine.generate_note_key();
    if (!note_key_res) {
        return common::Result<notes::NoteSummary>::fail(
            note_key_res.error().code, note_key_res.error().message);
    }

    const auto aad = crypto::AesGcmNoteCryptoEngine::make_note_aad(note_id_res.value());
    auto enc_res = engine.encrypt_note(plaintext, note_key_res.value(), aad);
    if (!enc_res) {
        crypto::cleanse_bytes(note_key_res.value());
        return common::Result<notes::NoteSummary>::fail(
            enc_res.error().code, enc_res.error().message);
    }

    auto blob_res = crypto::AesGcmNoteCryptoEngine::pack_encrypted_blob(enc_res.value());
    if (!blob_res) {
        crypto::cleanse_bytes(note_key_res.value());
        return common::Result<notes::NoteSummary>::fail(
            blob_res.error().code, blob_res.error().message);
    }

    auto wrapped_key_res = crypto::KeyManager::wrap_note_key_for_owner(
        note_key_res.value(), keys_res.value().master_key, note_id_res.value());
    crypto::cleanse_bytes(note_key_res.value());
    if (!wrapped_key_res) {
        return common::Result<notes::NoteSummary>::fail(
            wrapped_key_res.error().code, wrapped_key_res.error().message);
    }

    notes::UploadNoteInput input;
    input.note_id = std::move(note_id_res.value());
    input.original_filename = std::string(original_filename);
    input.file_size = static_cast<std::int64_t>(plaintext.size());
    if (ttl_seconds.has_value()) {
        input.expires_at = clock_->now_unix_seconds() + *ttl_seconds;
    }
    input.owner_wrapped_key = std::move(wrapped_key_res.value());
    input.encrypted_blob = std::move(blob_res.value());

    return api_.upload_note(session.access_token, input);
}

common::Result<notes::NoteSummary> SecureNoteClient::upload_note_file(
    const StoredSession& session,
    std::string_view raw_password,
    const std::filesystem::path& file_path,
    std::optional<std::int64_t> ttl_seconds) const {
    auto bytes_res = read_file_bytes(file_path);
    if (!bytes_res) {
        return common::Result<notes::NoteSummary>::fail(
            bytes_res.error().code, bytes_res.error().message);
    }
    // The server only accepts UTF-8 names; string() would use the ANSI code page on MSVC.
    const std::string filename = file_path.filename().u8string();
    auto res =
        upload_note_bytes(session, raw_password, filename, bytes_res.value(), ttl_seconds);
    crypto::cleanse_bytes(bytes_res.value());
    return res;
}

common::Result<DecryptedNoteResult> SecureNoteClient::download_note_bytes(
    const StoredSession& session,
    std::string_view raw_password,
    std::string_view note_id) const {
    auto keys_res = derive_session_keys(session, raw_password);
    if (!keys_res) {
        return common::Result<DecryptedNoteResult>::fail(
            keys_res.error().code, keys_res.error().message);
    }

    auto dl_res = api_.download_note(session.access_token, note_id);
    if (!dl_res) {
        return common::Result<DecryptedNoteResult>::fail(
            dl_res.error().code, dl_res.error().message);
    }

    const auto& data = dl_res.value();
    auto note_key_res = crypto::KeyManager::unwrap_note_key_for_owner(
        data.owner_wrapped_key, keys_res.value().master_key, data.summary.note_id);
    if (!note_key_res) {
        return common::Result<DecryptedNoteResult>::fail(
            note_key_res.error().code, note_key_res.error().message);
    }

    auto unpacked_res = crypto::AesGcmNoteCryptoEngine::unpack_encrypted_blob(data.encrypted_blob);
    if (!unpacked_res) {
        crypto::cleanse_bytes(note_key_res.value());
        return common::Result<DecryptedNoteResult>::fail(
            unpacked_res.error().code, unpacked_res.error().message);
    }

    crypto::AesGcmNoteCryptoEngine engine;
    const auto aad = crypto::AesGcmNoteCryptoEngine::make_note_aad(data.summary.note_id);
    auto pt_res = engine.decrypt_note(unpacked_res.value(), note_key_res.value(), aad);
    crypto::cleanse_bytes(note_key_res.value());
    if (!pt_res) {
        return common::Result<DecryptedNoteResult>::fail(
            pt_res.error().code, pt_res.error().message);
    }

    DecryptedNoteResult out;
    out.note_id = data.summary.note_id;
    out.original_filename = data.summary.original_filename;
    out.plaintext = std::move(pt_res.value());
    return common::Result<DecryptedNoteResult>::ok(std::move(out));
}

common::Result<notes::NoteSummary> SecureNoteClient::download_note_to_file(
    const StoredSession& session,
    std::string_view raw_password,
    std::string_view note_id,
    const std::filesystem::path& out_path) const {
    auto dec_res = download_note_bytes(session, raw_password, note_id);
    if (!dec_res) {
        return common::Result<notes::NoteSummary>::fail(
            dec_res.error().code, dec_res.error().message);
    }

    auto write_res = write_file_atomic(out_path, dec_res.value().plaintext);
    const std::int64_t size = static_cast<std::int64_t>(dec_res.value().plaintext.size());
    crypto::cleanse_bytes(dec_res.value().plaintext);
    if (!write_res) {
        return common::Result<notes::NoteSummary>::fail(
            write_res.error().code, write_res.error().message);
    }

    notes::NoteSummary summary;
    summary.note_id = dec_res.value().note_id;
    summary.original_filename = dec_res.value().original_filename;
    summary.file_size = size;
    return common::Result<notes::NoteSummary>::ok(std::move(summary));
}

common::Result<CreatedShareResult> SecureNoteClient::share_note(
    const StoredSession& session,
    std::string_view raw_password,
    std::string_view note_id,
    std::string_view recipient_username,
    std::int64_t ttl_seconds,
    std::optional<std::int64_t> max_uses,
    std::optional<std::string_view> expected_recipient_fingerprint) const {
    if (ttl_seconds <= 0) {
        return common::Result<CreatedShareResult>::fail(
            common::ErrorCode::InvalidInput, "TTL (--ttl) must be a positive number of seconds");
    }
    if (max_uses.has_value() && *max_uses <= 0) {
        return common::Result<CreatedShareResult>::fail(
            common::ErrorCode::InvalidInput,
            "Maximum uses (--max-uses) must be a positive integer");
    }

    auto keys_res = derive_session_keys(session, raw_password);
    if (!keys_res) {
        return common::Result<CreatedShareResult>::fail(
            keys_res.error().code, keys_res.error().message);
    }

    // Fetch ONLY the 60-byte owner_wrapped_key (~309B JSON) instead of full ciphertext blob!
    auto key_meta_res = api_.get_note_key(session.access_token, note_id);
    if (!key_meta_res) {
        return common::Result<CreatedShareResult>::fail(
            key_meta_res.error().code, key_meta_res.error().message);
    }

    auto recip_pub_res = api_.get_user_public_key(session.access_token, recipient_username);
    if (!recip_pub_res) {
        return common::Result<CreatedShareResult>::fail(
            recip_pub_res.error().code, recip_pub_res.error().message);
    }

    auto fp_res = crypto::KeyManager::public_key_fingerprint(recip_pub_res.value().dh_public_key);
    if (!fp_res) {
        return common::Result<CreatedShareResult>::fail(
            fp_res.error().code, fp_res.error().message);
    }
    if (expected_recipient_fingerprint.has_value() && !expected_recipient_fingerprint->empty()) {
        auto verify_res = crypto::KeyManager::verify_public_key_fingerprint(
            recip_pub_res.value().dh_public_key, *expected_recipient_fingerprint);
        if (!verify_res) {
            return common::Result<CreatedShareResult>::fail(
                verify_res.error().code, verify_res.error().message);
        }
        if (!verify_res.value()) {
            return common::Result<CreatedShareResult>::fail(
                common::ErrorCode::CryptoError,
                "Recipient X25519 public key fingerprint mismatch (possible server key "
                "substitution): got " + fp_res.value());
        }
    }

    auto note_key_res = crypto::KeyManager::unwrap_note_key_for_owner(
        key_meta_res.value().owner_wrapped_key,
        keys_res.value().master_key,
        key_meta_res.value().summary.note_id);
    if (!note_key_res) {
        return common::Result<CreatedShareResult>::fail(
            note_key_res.error().code, note_key_res.error().message);
    }

    auto dh_wrap_res = sharing::DhSessionEngine::wrap_note_key_for_recipient(
        note_key_res.value(),
        recip_pub_res.value().dh_public_key,
        key_meta_res.value().summary.note_id,
        recip_pub_res.value().username);
    crypto::cleanse_bytes(note_key_res.value());
    if (!dh_wrap_res) {
        return common::Result<CreatedShareResult>::fail(
            dh_wrap_res.error().code, dh_wrap_res.error().message);
    }

    sharing::CreateShareInput input;
    input.note_id = key_meta_res.value().summary.note_id;
    input.recipient_username = recip_pub_res.value().username;
    input.eph_public_key = std::move(dh_wrap_res.value().eph_public_key);
    input.share_salt = std::move(dh_wrap_res.value().share_salt);
    input.wrapped_note_key = std::move(dh_wrap_res.value().wrapped_note_key);
    input.expires_at = clock_->now_unix_seconds() + ttl_seconds;
    input.max_uses = max_uses;

    auto create_res = api_.create_share(session.access_token, input);
    if (!create_res) {
        return common::Result<CreatedShareResult>::fail(
            create_res.error().code, create_res.error().message);
    }

    CreatedShareResult out;
    out.summary = std::move(create_res.value());
    out.share_url = api_.server_base_url() + out.summary.share_path;
    out.recipient_fingerprint = std::move(fp_res.value());
    return common::Result<CreatedShareResult>::ok(std::move(out));
}

common::Result<DecryptedNoteResult> SecureNoteClient::open_shared_note_bytes(
    const StoredSession& session,
    std::string_view raw_password,
    std::string_view share_url_or_id) const {
    auto target_res = parse_share_target(share_url_or_id, api_.server_base_url());
    if (!target_res) {
        return common::Result<DecryptedNoteResult>::fail(
            target_res.error().code, target_res.error().message);
    }

    // The bearer token belongs to the server that issued it. A share URL is untrusted input:
    // sending the token to whatever host it names would hand the session to that host.
    const std::string& session_server =
        session.server_url.empty() ? api_.server_base_url() : session.server_url;
    if (canonical_origin(target_res.value().server_url) != canonical_origin(session_server)) {
        return common::Result<DecryptedNoteResult>::fail(
            common::ErrorCode::InvalidInput,
            "Share URL points to " + target_res.value().server_url +
                " but this session belongs to " + session_server +
                "; refusing to send the session token there. If it is the same server under "
                "another address, pass only the share_id");
    }

    auto keys_res = derive_session_keys(session, raw_password);
    if (!keys_res) {
        return common::Result<DecryptedNoteResult>::fail(
            keys_res.error().code, keys_res.error().message);
    }

    auto dh_priv_res = crypto::KeyManager::unwrap_dh_private_key(
        session.key_bundle.encrypted_dh_private_key,
        keys_res.value().master_key,
        session.username);
    if (!dh_priv_res) {
        return common::Result<DecryptedNoteResult>::fail(
            dh_priv_res.error().code, dh_priv_res.error().message);
    }

    ApiClient session_api(session_server);
    auto open_res = session_api.open_share(session.access_token, target_res.value().share_id);
    if (!open_res) {
        crypto::cleanse_bytes(dh_priv_res.value());
        return common::Result<DecryptedNoteResult>::fail(
            open_res.error().code, open_res.error().message);
    }

    const auto& payload = open_res.value();
    sharing::WrappedShareKeyBundle bundle;
    bundle.eph_public_key = payload.eph_public_key;
    bundle.share_salt = payload.share_salt;
    bundle.wrapped_note_key = payload.wrapped_note_key;

    auto note_key_res = sharing::DhSessionEngine::unwrap_note_key_as_recipient(
        bundle, dh_priv_res.value(), payload.note_id, session.username);
    crypto::cleanse_bytes(dh_priv_res.value());
    if (!note_key_res) {
        return common::Result<DecryptedNoteResult>::fail(
            note_key_res.error().code, note_key_res.error().message);
    }

    auto unpacked_res =
        crypto::AesGcmNoteCryptoEngine::unpack_encrypted_blob(payload.encrypted_blob);
    if (!unpacked_res) {
        crypto::cleanse_bytes(note_key_res.value());
        return common::Result<DecryptedNoteResult>::fail(
            unpacked_res.error().code, unpacked_res.error().message);
    }

    crypto::AesGcmNoteCryptoEngine engine;
    const auto aad = crypto::AesGcmNoteCryptoEngine::make_note_aad(payload.note_id);
    auto pt_res = engine.decrypt_note(unpacked_res.value(), note_key_res.value(), aad);
    crypto::cleanse_bytes(note_key_res.value());
    if (!pt_res) {
        return common::Result<DecryptedNoteResult>::fail(
            pt_res.error().code, pt_res.error().message);
    }

    DecryptedNoteResult out;
    out.note_id = payload.note_id;
    out.original_filename = payload.original_filename;
    out.plaintext = std::move(pt_res.value());
    return common::Result<DecryptedNoteResult>::ok(std::move(out));
}

common::Result<DecryptedNoteResult> SecureNoteClient::open_shared_note_to_file(
    const StoredSession& session,
    std::string_view raw_password,
    std::string_view share_url_or_id,
    const std::filesystem::path& out_path) const {
    auto dec_res = open_shared_note_bytes(session, raw_password, share_url_or_id);
    if (!dec_res) {
        return common::Result<DecryptedNoteResult>::fail(
            dec_res.error().code, dec_res.error().message);
    }

    auto write_res = write_file_atomic(out_path, dec_res.value().plaintext);
    if (!write_res) {
        crypto::cleanse_bytes(dec_res.value().plaintext);
        return common::Result<DecryptedNoteResult>::fail(
            write_res.error().code, write_res.error().message);
    }

    return dec_res;
}

}  // namespace noteshare::client
