#include "noteshare/client/api_client.hpp"

#include <charconv>
#include <utility>

#include "noteshare/common/encoding.hpp"
#include "noteshare/common/protocol.hpp"

namespace noteshare::client {

namespace {

httplib::Client create_http_client(const std::string& base_url) {
    httplib::Client cli(base_url);
    cli.set_connection_timeout(5, 0);
    cli.set_read_timeout(15, 0);
    cli.set_write_timeout(15, 0);
    return cli;
}

std::optional<std::int64_t> parse_i64(std::string_view s) {
    if (s.empty()) {
        return std::nullopt;
    }
    std::int64_t v = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || ptr != s.data() + s.size()) {
        return std::nullopt;
    }
    return v;
}

notes::NoteSummary parse_note_summary(const nlohmann::json& j) {
    notes::NoteSummary s;
    s.note_id = j.value("note_id", std::string{});
    s.owner_user_id = j.value("owner_user_id", std::int64_t{0});
    s.original_filename = j.value("original_filename", std::string{});
    s.file_size = j.value("file_size", std::int64_t{0});
    if (j.contains("expires_at") && j["expires_at"].is_number_integer()) {
        s.expires_at = j["expires_at"].get<std::int64_t>();
    }
    s.created_at = j.value("created_at", std::int64_t{0});
    s.updated_at = j.value("updated_at", std::int64_t{0});
    return s;
}

sharing::ShareSummary parse_share_summary(const nlohmann::json& j) {
    sharing::ShareSummary s;
    s.share_id = j.value("share_id", std::string{});
    s.share_path = j.value("share_path", std::string{});
    s.note_id = j.value("note_id", std::string{});
    s.original_filename = j.value("original_filename", std::string{});
    s.owner_user_id = j.value("owner_user_id", std::int64_t{0});
    s.owner_username = j.value("owner_username", std::string{});
    s.recipient_user_id = j.value("recipient_user_id", std::int64_t{0});
    s.recipient_username = j.value("recipient_username", std::string{});
    s.expires_at = j.value("expires_at", std::int64_t{0});
    if (j.contains("revoked_at") && j["revoked_at"].is_number_integer()) {
        s.revoked_at = j["revoked_at"].get<std::int64_t>();
    }
    if (j.contains("max_uses") && j["max_uses"].is_number_integer()) {
        s.max_uses = j["max_uses"].get<std::int64_t>();
    }
    s.access_count = j.value("access_count", std::int64_t{0});
    s.created_at = j.value("created_at", std::int64_t{0});
    s.status = j.value("status", std::string{});
    return s;
}

}  // namespace

ApiClient::ApiClient(std::string server_base_url)
    : server_base_url_(std::move(server_base_url)) {
    while (!server_base_url_.empty() && server_base_url_.back() == '/') {
        server_base_url_.pop_back();
    }
}

httplib::Headers ApiClient::bearer_headers(std::string_view access_token) {
    return {
        {common::protocol::kAuthHeaderName,
         std::string(common::protocol::kBearerPrefix) + std::string(access_token)}
    };
}

common::Result<nlohmann::json> ApiClient::parse_envelope(
    const httplib::Result& res) const {
    if (!res) {
        return common::Result<nlohmann::json>::fail(
            common::ErrorCode::NetworkError,
            "Failed to connect to server at " + server_base_url_ + " (" +
                httplib::to_string(res.error()) + ")");
    }

    const auto doc = nlohmann::json::parse(res->body, nullptr, false);
    if (!doc.is_object()) {
        return common::Result<nlohmann::json>::fail(
            common::ErrorCode::InternalError,
            "Server returned non-JSON response (HTTP " +
                std::to_string(res->status) + ")");
    }

    if (!doc.value("ok", false)) {
        common::ErrorCode code = common::ErrorCode::InternalError;
        std::string msg = "Server rejected request";
        if (doc.contains("error") && doc["error"].is_object()) {
            code = common::error_code_from_string(
                doc["error"].value("code", "INTERNAL_ERROR"));
            msg = doc["error"].value("message", msg);
        }
        return common::Result<nlohmann::json>::fail(code, std::move(msg));
    }

    if (!doc.contains("data") || !doc["data"].is_object()) {
        return common::Result<nlohmann::json>::fail(
            common::ErrorCode::InternalError,
            "Server response missing 'data' object");
    }

    return common::Result<nlohmann::json>::ok(doc["data"]);
}

common::Result<bool> ApiClient::health_check() const {
    auto cli = create_http_client(server_base_url_);
    auto res = cli.Get(common::protocol::kHealthEndpoint);
    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<bool>::fail(
            parsed.error().code, parsed.error().message);
    }
    return common::Result<bool>::ok(
        parsed.value().value("status", "") == "healthy");
}

common::Result<auth::ClientKdfParams> ApiClient::get_kdf_params(
    std::string_view username) const {
    auto cli = create_http_client(server_base_url_);
    const nlohmann::json req_body = {{"username", username}};
    auto res = cli.Post(
        common::protocol::kAuthKdfParamsEndpoint,
        req_body.dump(),
        common::protocol::kJsonContentType);

    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<auth::ClientKdfParams>::fail(
            parsed.error().code, parsed.error().message);
    }

    const auto& data = parsed.value();
    auto salt_res = common::base64url_decode(data.value("kdf_salt", std::string{}));
    if (!salt_res) {
        return common::Result<auth::ClientKdfParams>::fail(
            common::ErrorCode::InternalError, "Malformed kdf_salt in server response");
    }

    auth::ClientKdfParams params;
    params.kdf_salt = std::move(salt_res.value());
    params.kdf_iterations =
        data.value("kdf_iterations", crypto::KeyManager::kDefaultKdfIterations);
    return common::Result<auth::ClientKdfParams>::ok(std::move(params));
}

common::Result<auth::PublicUserInfo> ApiClient::register_user(
    std::string_view username,
    std::string_view password,
    const std::optional<crypto::UserKeyBundle>& key_bundle) const {
    auto cli = create_http_client(server_base_url_);
    nlohmann::json req_body = {
        {"username", username},
        {"password", password}
    };
    if (key_bundle.has_value()) {
        req_body["kdf_salt"] = common::base64url_encode(key_bundle->kdf_salt);
        req_body["kdf_iterations"] = key_bundle->kdf_iterations;
        req_body["dh_public_key"] = common::base64url_encode(key_bundle->dh_public_key);
        req_body["encrypted_dh_private_key"] =
            common::base64url_encode(key_bundle->encrypted_dh_private_key);
    }

    auto res = cli.Post(
        common::protocol::kAuthRegisterEndpoint,
        req_body.dump(),
        common::protocol::kJsonContentType);

    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<auth::PublicUserInfo>::fail(
            parsed.error().code, parsed.error().message);
    }

    const auto& data = parsed.value();
    auth::PublicUserInfo info;
    info.user_id = data.value("user_id", std::int64_t{0});
    info.username = data.value("username", std::string{});
    info.created_at = data.value("created_at", std::int64_t{0});
    return common::Result<auth::PublicUserInfo>::ok(std::move(info));
}

common::Result<auth::AuthSession> ApiClient::login(
    std::string_view username,
    std::string_view password) const {
    auto cli = create_http_client(server_base_url_);
    const nlohmann::json req_body = {
        {"username", username},
        {"password", password}
    };
    auto res = cli.Post(
        common::protocol::kAuthLoginEndpoint,
        req_body.dump(),
        common::protocol::kJsonContentType);

    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<auth::AuthSession>::fail(
            parsed.error().code, parsed.error().message);
    }

    const auto& data = parsed.value();
    if (!data.contains("user") || !data["user"].is_object()) {
        return common::Result<auth::AuthSession>::fail(
            common::ErrorCode::InternalError, "Login response missing user object");
    }

    auth::AuthSession session;
    session.user.user_id = data["user"].value("user_id", std::int64_t{0});
    session.user.username = data["user"].value("username", std::string{});
    session.user.created_at = data["user"].value("created_at", std::int64_t{0});
    session.access_token = data.value("access_token", std::string{});
    session.issued_at = data.value("issued_at", std::int64_t{0});
    session.expires_at = data.value("expires_at", std::int64_t{0});

    if (data.contains("key_bundle") && data["key_bundle"].is_object()) {
        const auto& kb = data["key_bundle"];
        auto salt_res = common::base64url_decode(kb.value("kdf_salt", std::string{}));
        auto pub_res = common::base64url_decode(kb.value("dh_public_key", std::string{}));
        auto priv_res =
            common::base64url_decode(kb.value("encrypted_dh_private_key", std::string{}));
        if (!salt_res || !pub_res || !priv_res) {
            return common::Result<auth::AuthSession>::fail(
                common::ErrorCode::InternalError, "Login response has malformed key_bundle");
        }
        session.key_bundle.kdf_salt = std::move(salt_res.value());
        session.key_bundle.kdf_iterations =
            kb.value("kdf_iterations", crypto::KeyManager::kDefaultKdfIterations);
        session.key_bundle.dh_public_key = std::move(pub_res.value());
        session.key_bundle.encrypted_dh_private_key = std::move(priv_res.value());
    }

    return common::Result<auth::AuthSession>::ok(std::move(session));
}

common::Result<void> ApiClient::logout(std::string_view access_token) const {
    auto cli = create_http_client(server_base_url_);
    auto res = cli.Post(
        common::protocol::kAuthLogoutEndpoint,
        bearer_headers(access_token),
        "{}",
        common::protocol::kJsonContentType);

    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<void>::fail(
            parsed.error().code, parsed.error().message);
    }
    return common::Result<void>::ok();
}

common::Result<auth::AuthenticatedPrincipal> ApiClient::whoami(
    std::string_view access_token) const {
    auto cli = create_http_client(server_base_url_);
    auto res = cli.Get(
        common::protocol::kAuthMeEndpoint,
        bearer_headers(access_token));

    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<auth::AuthenticatedPrincipal>::fail(
            parsed.error().code, parsed.error().message);
    }

    const auto& data = parsed.value();
    auth::AuthenticatedPrincipal p;
    p.user_id = data.value("user_id", std::int64_t{0});
    p.username = data.value("username", std::string{});
    p.issued_at = data.value("issued_at", std::int64_t{0});
    p.expires_at = data.value("expires_at", std::int64_t{0});
    return common::Result<auth::AuthenticatedPrincipal>::ok(std::move(p));
}

common::Result<auth::AuthenticatedPrincipal> ApiClient::get_user_account(
    std::string_view access_token,
    std::int64_t target_user_id) const {
    auto cli = create_http_client(server_base_url_);
    const std::string endpoint =
        "/api/v1/users/" + std::to_string(target_user_id) + "/account";
    auto res = cli.Get(endpoint, bearer_headers(access_token));

    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<auth::AuthenticatedPrincipal>::fail(
            parsed.error().code, parsed.error().message);
    }

    const auto& data = parsed.value();
    auth::AuthenticatedPrincipal p;
    p.user_id = data.value("user_id", std::int64_t{0});
    p.username = data.value("username", std::string{});
    p.expires_at = data.value("expires_at", std::int64_t{0});
    return common::Result<auth::AuthenticatedPrincipal>::ok(std::move(p));
}

common::Result<auth::UserPublicKeyInfo> ApiClient::get_user_public_key(
    std::string_view access_token,
    std::string_view target_username) const {
    auto cli = create_http_client(server_base_url_);
    const std::string endpoint =
        std::string(common::protocol::kUsersEndpointPrefix) + "/" +
        std::string(target_username) + "/public-key";
    auto res = cli.Get(endpoint, bearer_headers(access_token));

    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<auth::UserPublicKeyInfo>::fail(
            parsed.error().code, parsed.error().message);
    }

    const auto& data = parsed.value();
    auto pub_res = common::base64url_decode(data.value("dh_public_key", std::string{}));
    if (!pub_res) {
        return common::Result<auth::UserPublicKeyInfo>::fail(
            common::ErrorCode::InternalError, "Malformed dh_public_key in server response");
    }

    auth::UserPublicKeyInfo info;
    info.user_id = data.value("user_id", std::int64_t{0});
    info.username = data.value("username", std::string{});
    info.dh_public_key = std::move(pub_res.value());
    return common::Result<auth::UserPublicKeyInfo>::ok(std::move(info));
}

common::Result<notes::NoteSummary> ApiClient::upload_note(
    std::string_view access_token,
    const notes::UploadNoteInput& input) const {
    auto cli = create_http_client(server_base_url_);
    auto headers = bearer_headers(access_token);
    headers.emplace("X-NoteShare-Note-Id", input.note_id);
    headers.emplace(
        "X-NoteShare-Filename-B64", common::base64url_encode_string(input.original_filename));
    headers.emplace("X-NoteShare-File-Size", std::to_string(input.file_size));
    headers.emplace(
        "X-NoteShare-Wrapped-Key", common::base64url_encode(input.owner_wrapped_key));
    if (input.expires_at.has_value()) {
        headers.emplace("X-NoteShare-Expires-At", std::to_string(*input.expires_at));
    }

    auto res = cli.Post(
        common::protocol::kNotesBinaryUploadEndpoint,
        headers,
        reinterpret_cast<const char*>(input.encrypted_blob.data()),
        input.encrypted_blob.size(),
        common::protocol::kOctetStreamContentType);

    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<notes::NoteSummary>::fail(
            parsed.error().code, parsed.error().message);
    }
    return common::Result<notes::NoteSummary>::ok(parse_note_summary(parsed.value()));
}

common::Result<notes::NoteSummary> ApiClient::upload_note_json(
    std::string_view access_token,
    const notes::UploadNoteInput& input) const {
    auto cli = create_http_client(server_base_url_);
    nlohmann::json req_body = {
        {"note_id", input.note_id},
        {"original_filename", input.original_filename},
        {"file_size", input.file_size},
        {"owner_wrapped_key", common::base64url_encode(input.owner_wrapped_key)},
        {"encrypted_blob", common::base64url_encode(input.encrypted_blob)}
    };
    if (input.expires_at.has_value()) {
        req_body["expires_at"] = *input.expires_at;
    }
    auto res = cli.Post(
        common::protocol::kNotesEndpointPrefix,
        bearer_headers(access_token),
        req_body.dump(),
        common::protocol::kJsonContentType);

    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<notes::NoteSummary>::fail(
            parsed.error().code, parsed.error().message);
    }
    return common::Result<notes::NoteSummary>::ok(parse_note_summary(parsed.value()));
}

common::Result<std::vector<notes::NoteSummary>> ApiClient::list_notes(
    std::string_view access_token) const {
    auto cli = create_http_client(server_base_url_);
    auto res = cli.Get(common::protocol::kNotesEndpointPrefix, bearer_headers(access_token));

    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<std::vector<notes::NoteSummary>>::fail(
            parsed.error().code, parsed.error().message);
    }

    std::vector<notes::NoteSummary> items;
    if (parsed.value().contains("notes") && parsed.value()["notes"].is_array()) {
        for (const auto& j : parsed.value()["notes"]) {
            items.push_back(parse_note_summary(j));
        }
    }
    return common::Result<std::vector<notes::NoteSummary>>::ok(std::move(items));
}

common::Result<notes::NoteKeyMetadata> ApiClient::get_note_key(
    std::string_view access_token,
    std::string_view note_id) const {
    auto cli = create_http_client(server_base_url_);
    const std::string endpoint =
        std::string(common::protocol::kNotesEndpointPrefix) + "/" + std::string(note_id) + "/key";
    auto res = cli.Get(endpoint, bearer_headers(access_token));

    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<notes::NoteKeyMetadata>::fail(
            parsed.error().code, parsed.error().message);
    }

    const auto& data = parsed.value();
    auto wrapped_res = common::base64url_decode(data.value("owner_wrapped_key", std::string{}));
    if (!wrapped_res) {
        return common::Result<notes::NoteKeyMetadata>::fail(
            common::ErrorCode::InternalError, "Malformed owner_wrapped_key in key response");
    }

    notes::NoteKeyMetadata meta;
    meta.summary = parse_note_summary(data);
    meta.owner_wrapped_key = std::move(wrapped_res.value());
    return common::Result<notes::NoteKeyMetadata>::ok(std::move(meta));
}

common::Result<notes::NoteDownloadData> ApiClient::download_note(
    std::string_view access_token,
    std::string_view note_id) const {
    auto cli = create_http_client(server_base_url_);
    const std::string endpoint =
        std::string(common::protocol::kNotesEndpointPrefix) + "/" +
        std::string(note_id) + "/binary";
    auto res = cli.Get(endpoint, bearer_headers(access_token));
    if (!res) {
        return common::Result<notes::NoteDownloadData>::fail(
            common::ErrorCode::NetworkError,
            "Failed to connect to server at " + server_base_url_);
    }

    if (res->status != 200) {
        auto err_env = parse_envelope(res);
        if (!err_env) {
            return common::Result<notes::NoteDownloadData>::fail(
                err_env.error().code, err_env.error().message);
        }
        return common::Result<notes::NoteDownloadData>::fail(
            common::ErrorCode::InternalError, "Unexpected status on binary note download");
    }

    auto fname_res =
        common::base64url_decode_to_string(res->get_header_value("X-NoteShare-Filename-B64"));
    auto wrapped_res =
        common::base64url_decode(res->get_header_value("X-NoteShare-Wrapped-Key"));
    if (!fname_res || !wrapped_res) {
        return common::Result<notes::NoteDownloadData>::fail(
            common::ErrorCode::InternalError, "Malformed binary download headers");
    }

    notes::NoteDownloadData out;
    out.summary.note_id = res->get_header_value("X-NoteShare-Note-Id");
    out.summary.owner_user_id =
        parse_i64(res->get_header_value("X-NoteShare-Owner-Id")).value_or(0);
    out.summary.original_filename = std::move(fname_res.value());
    out.summary.file_size =
        parse_i64(res->get_header_value("X-NoteShare-File-Size")).value_or(0);
    if (res->has_header("X-NoteShare-Expires-At")) {
        out.summary.expires_at = parse_i64(res->get_header_value("X-NoteShare-Expires-At"));
    }
    out.summary.created_at =
        parse_i64(res->get_header_value("X-NoteShare-Created-At")).value_or(0);
    out.summary.updated_at =
        parse_i64(res->get_header_value("X-NoteShare-Updated-At")).value_or(0);
    out.owner_wrapped_key = std::move(wrapped_res.value());
    out.encrypted_blob.assign(
        reinterpret_cast<const std::uint8_t*>(res->body.data()),
        reinterpret_cast<const std::uint8_t*>(res->body.data()) + res->body.size());
    return common::Result<notes::NoteDownloadData>::ok(std::move(out));
}

common::Result<notes::NoteDownloadData> ApiClient::download_note_json(
    std::string_view access_token,
    std::string_view note_id) const {
    auto cli = create_http_client(server_base_url_);
    const std::string endpoint =
        std::string(common::protocol::kNotesEndpointPrefix) + "/" + std::string(note_id);
    auto res = cli.Get(endpoint, bearer_headers(access_token));

    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<notes::NoteDownloadData>::fail(
            parsed.error().code, parsed.error().message);
    }

    const auto& data = parsed.value();
    auto wrapped_res = common::base64url_decode(data.value("owner_wrapped_key", std::string{}));
    auto blob_res = common::base64url_decode(data.value("encrypted_blob", std::string{}));
    if (!wrapped_res || !blob_res) {
        return common::Result<notes::NoteDownloadData>::fail(
            common::ErrorCode::InternalError, "Malformed binary fields in note download response");
    }

    notes::NoteDownloadData out;
    out.summary = parse_note_summary(data);
    out.owner_wrapped_key = std::move(wrapped_res.value());
    out.encrypted_blob = std::move(blob_res.value());
    return common::Result<notes::NoteDownloadData>::ok(std::move(out));
}

common::Result<void> ApiClient::delete_note(
    std::string_view access_token,
    std::string_view note_id) const {
    auto cli = create_http_client(server_base_url_);
    const std::string endpoint =
        std::string(common::protocol::kNotesEndpointPrefix) + "/" + std::string(note_id);
    auto res = cli.Delete(endpoint, bearer_headers(access_token));

    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<void>::fail(parsed.error().code, parsed.error().message);
    }
    return common::Result<void>::ok();
}

common::Result<sharing::ShareSummary> ApiClient::create_share(
    std::string_view access_token,
    const sharing::CreateShareInput& input) const {
    auto cli = create_http_client(server_base_url_);
    nlohmann::json req_body = {
        {"note_id", input.note_id},
        {"recipient_username", input.recipient_username},
        {"eph_public_key", common::base64url_encode(input.eph_public_key)},
        {"share_salt", common::base64url_encode(input.share_salt)},
        {"wrapped_note_key", common::base64url_encode(input.wrapped_note_key)},
        {"expires_at", input.expires_at}
    };
    if (input.max_uses.has_value()) {
        req_body["max_uses"] = *input.max_uses;
    }
    auto res = cli.Post(
        common::protocol::kSharesEndpointPrefix,
        bearer_headers(access_token),
        req_body.dump(),
        common::protocol::kJsonContentType);

    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<sharing::ShareSummary>::fail(
            parsed.error().code, parsed.error().message);
    }
    return common::Result<sharing::ShareSummary>::ok(parse_share_summary(parsed.value()));
}

common::Result<std::vector<sharing::ShareSummary>> ApiClient::list_shares(
    std::string_view access_token) const {
    auto cli = create_http_client(server_base_url_);
    auto res = cli.Get(common::protocol::kSharesEndpointPrefix, bearer_headers(access_token));

    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<std::vector<sharing::ShareSummary>>::fail(
            parsed.error().code, parsed.error().message);
    }

    std::vector<sharing::ShareSummary> items;
    if (parsed.value().contains("shares") && parsed.value()["shares"].is_array()) {
        for (const auto& j : parsed.value()["shares"]) {
            items.push_back(parse_share_summary(j));
        }
    }
    return common::Result<std::vector<sharing::ShareSummary>>::ok(std::move(items));
}

common::Result<std::vector<sharing::ShareSummary>> ApiClient::list_received_shares(
    std::string_view access_token) const {
    auto cli = create_http_client(server_base_url_);
    auto res = cli.Get(common::protocol::kSharesReceivedEndpoint, bearer_headers(access_token));

    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<std::vector<sharing::ShareSummary>>::fail(
            parsed.error().code, parsed.error().message);
    }

    std::vector<sharing::ShareSummary> items;
    if (parsed.value().contains("shares") && parsed.value()["shares"].is_array()) {
        for (const auto& j : parsed.value()["shares"]) {
            items.push_back(parse_share_summary(j));
        }
    }
    return common::Result<std::vector<sharing::ShareSummary>>::ok(std::move(items));
}

common::Result<sharing::ShareAccessPayload> ApiClient::open_share(
    std::string_view access_token,
    std::string_view share_id) const {
    auto cli = create_http_client(server_base_url_);
    const std::string endpoint =
        std::string(common::protocol::kSharesEndpointPrefix) + "/" +
        std::string(share_id) + "/binary";
    auto res = cli.Get(endpoint, bearer_headers(access_token));
    if (!res) {
        return common::Result<sharing::ShareAccessPayload>::fail(
            common::ErrorCode::NetworkError,
            "Failed to connect to server at " + server_base_url_);
    }

    if (res->status != 200) {
        auto err_env = parse_envelope(res);
        if (!err_env) {
            return common::Result<sharing::ShareAccessPayload>::fail(
                err_env.error().code, err_env.error().message);
        }
        return common::Result<sharing::ShareAccessPayload>::fail(
            common::ErrorCode::InternalError, "Unexpected status on binary share open");
    }

    auto fname_res =
        common::base64url_decode_to_string(res->get_header_value("X-NoteShare-Filename-B64"));
    auto eph_res =
        common::base64url_decode(res->get_header_value("X-NoteShare-Eph-PubKey"));
    auto salt_res =
        common::base64url_decode(res->get_header_value("X-NoteShare-Share-Salt"));
    auto wrapped_res =
        common::base64url_decode(res->get_header_value("X-NoteShare-Wrapped-Key"));
    if (!fname_res || !eph_res || !salt_res || !wrapped_res) {
        return common::Result<sharing::ShareAccessPayload>::fail(
            common::ErrorCode::InternalError, "Malformed binary share headers");
    }

    sharing::ShareAccessPayload out;
    out.share_id = res->get_header_value("X-NoteShare-Share-Id");
    out.note_id = res->get_header_value("X-NoteShare-Note-Id");
    out.owner_username = res->get_header_value("X-NoteShare-Owner");
    out.recipient_username = res->get_header_value("X-NoteShare-Recipient");
    out.original_filename = std::move(fname_res.value());
    out.file_size =
        parse_i64(res->get_header_value("X-NoteShare-File-Size")).value_or(0);
    out.eph_public_key = std::move(eph_res.value());
    out.share_salt = std::move(salt_res.value());
    out.wrapped_note_key = std::move(wrapped_res.value());
    out.expires_at =
        parse_i64(res->get_header_value("X-NoteShare-Expires-At")).value_or(0);
    if (res->has_header("X-NoteShare-Max-Uses")) {
        out.max_uses = parse_i64(res->get_header_value("X-NoteShare-Max-Uses"));
    }
    out.access_count =
        parse_i64(res->get_header_value("X-NoteShare-Access-Count")).value_or(0);
    out.created_at =
        parse_i64(res->get_header_value("X-NoteShare-Created-At")).value_or(0);
    out.encrypted_blob.assign(
        reinterpret_cast<const std::uint8_t*>(res->body.data()),
        reinterpret_cast<const std::uint8_t*>(res->body.data()) + res->body.size());
    return common::Result<sharing::ShareAccessPayload>::ok(std::move(out));
}

common::Result<std::int64_t> ApiClient::revoke_share(
    std::string_view access_token,
    std::string_view share_id) const {
    auto cli = create_http_client(server_base_url_);
    const std::string endpoint =
        std::string(common::protocol::kSharesEndpointPrefix) + "/" + std::string(share_id);
    auto res = cli.Delete(endpoint, bearer_headers(access_token));

    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<std::int64_t>::fail(parsed.error().code, parsed.error().message);
    }
    return common::Result<std::int64_t>::ok(parsed.value().value("revoked_at", std::int64_t{0}));
}

common::Result<std::int64_t> ApiClient::purge_expired_shares(
    std::string_view access_token) const {
    auto cli = create_http_client(server_base_url_);
    auto res = cli.Post(
        common::protocol::kSharesPurgeEndpoint,
        bearer_headers(access_token),
        "{}",
        common::protocol::kJsonContentType);

    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<std::int64_t>::fail(parsed.error().code, parsed.error().message);
    }
    return common::Result<std::int64_t>::ok(parsed.value().value("purged_count", std::int64_t{0}));
}

common::Result<std::vector<sharing::ShareAccessLogEntry>> ApiClient::list_share_logs(
    std::string_view access_token,
    std::string_view share_id) const {
    auto cli = create_http_client(server_base_url_);
    const std::string endpoint =
        std::string(common::protocol::kSharesEndpointPrefix) + "/" +
        std::string(share_id) + "/logs";
    auto res = cli.Get(endpoint, bearer_headers(access_token));

    auto parsed = parse_envelope(res);
    if (!parsed) {
        return common::Result<std::vector<sharing::ShareAccessLogEntry>>::fail(
            parsed.error().code, parsed.error().message);
    }

    std::vector<sharing::ShareAccessLogEntry> logs;
    if (parsed.value().contains("logs") && parsed.value()["logs"].is_array()) {
        for (const auto& j : parsed.value()["logs"]) {
            sharing::ShareAccessLogEntry entry;
            entry.log_id = j.value("log_id", std::int64_t{0});
            entry.share_id = j.value("share_id", std::string{});
            entry.accessor_user_id = j.value("accessor_user_id", std::int64_t{0});
            entry.accessor_username = j.value("accessor_username", std::string{});
            entry.outcome = j.value("outcome", std::string{});
            entry.accessed_at = j.value("accessed_at", std::int64_t{0});
            logs.push_back(std::move(entry));
        }
    }
    return common::Result<std::vector<sharing::ShareAccessLogEntry>>::ok(std::move(logs));
}

}  // namespace noteshare::client
