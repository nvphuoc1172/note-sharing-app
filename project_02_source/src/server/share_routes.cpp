#include "noteshare/server/share_routes.hpp"

#include <string>

#include <nlohmann/json.hpp>

#include "noteshare/common/encoding.hpp"
#include "noteshare/common/protocol.hpp"
#include "noteshare/server/auth_routes.hpp"

namespace noteshare::server {

namespace {

std::string get_auth_header(const httplib::Request& req) {
    if (req.has_header(common::protocol::kAuthHeaderName)) {
        return req.get_header_value(common::protocol::kAuthHeaderName);
    }
    return "";
}

nlohmann::json share_summary_to_json(const sharing::ShareSummary& s) {
    nlohmann::json j = {
        {"share_id", s.share_id},
        {"share_path", s.share_path},
        {"note_id", s.note_id},
        {"original_filename", s.original_filename},
        {"owner_user_id", s.owner_user_id},
        {"owner_username", s.owner_username},
        {"recipient_user_id", s.recipient_user_id},
        {"recipient_username", s.recipient_username},
        {"expires_at", s.expires_at},
        {"access_count", s.access_count},
        {"created_at", s.created_at},
        {"status", s.status}
    };
    if (s.revoked_at.has_value()) {
        j["revoked_at"] = *s.revoked_at;
    } else {
        j["revoked_at"] = nullptr;
    }
    if (s.max_uses.has_value()) {
        j["max_uses"] = *s.max_uses;
    } else {
        j["max_uses"] = nullptr;
    }
    return j;
}

}  // namespace

void register_share_routes(
    httplib::Server& http,
    std::shared_ptr<sharing::ShareService> share_service,
    std::shared_ptr<access_control::AccessControl> access_control) {
    // POST /api/v1/shares
    http.Post(
        common::protocol::kSharesEndpointPrefix,
        [share_service, access_control](const httplib::Request& req, httplib::Response& res) {
            auto principal_res = access_control->require_authenticated(get_auth_header(req));
            if (!principal_res) {
                send_json_error(
                    res, principal_res.error().code, principal_res.error().message);
                return;
            }

            const auto body = nlohmann::json::parse(req.body, nullptr, false);
            if (!body.is_object() ||
                !body.contains("note_id") || !body["note_id"].is_string() ||
                !body.contains("recipient_username") || !body["recipient_username"].is_string() ||
                !body.contains("eph_public_key") || !body["eph_public_key"].is_string() ||
                !body.contains("share_salt") || !body["share_salt"].is_string() ||
                !body.contains("wrapped_note_key") || !body["wrapped_note_key"].is_string() ||
                !body.contains("expires_at") || !body["expires_at"].is_number_integer()) {
                send_json_error(
                    res,
                    common::ErrorCode::InvalidInput,
                    "Creating a share requires 'note_id', 'recipient_username', "
                    "'eph_public_key', 'share_salt', 'wrapped_note_key', and 'expires_at'");
                return;
            }

            auto eph_res = common::base64url_decode(body["eph_public_key"].get<std::string>());
            auto salt_res = common::base64url_decode(body["share_salt"].get<std::string>());
            auto wrapped_res =
                common::base64url_decode(body["wrapped_note_key"].get<std::string>());
            if (!eph_res || !salt_res || !wrapped_res) {
                send_json_error(
                    res,
                    common::ErrorCode::InvalidInput,
                    "Malformed base64url in share cryptographic fields");
                return;
            }

            sharing::CreateShareInput input;
            input.note_id = body["note_id"].get<std::string>();
            input.recipient_username = body["recipient_username"].get<std::string>();
            input.eph_public_key = std::move(eph_res.value());
            input.share_salt = std::move(salt_res.value());
            input.wrapped_note_key = std::move(wrapped_res.value());
            input.expires_at = body["expires_at"].get<std::int64_t>();
            if (body.contains("max_uses") && !body["max_uses"].is_null()) {
                if (!body["max_uses"].is_number_integer()) {
                    send_json_error(
                        res,
                        common::ErrorCode::InvalidInput,
                        "'max_uses' must be an integer when provided");
                    return;
                }
                input.max_uses = body["max_uses"].get<std::int64_t>();
            }

            auto create_res = share_service->create_share(principal_res.value(), input);
            if (!create_res) {
                send_json_error(res, create_res.error().code, create_res.error().message);
                return;
            }

            send_json_success(res, 201, share_summary_to_json(create_res.value()));
        });

    // GET /api/v1/shares
    http.Get(
        common::protocol::kSharesEndpointPrefix,
        [share_service, access_control](const httplib::Request& req, httplib::Response& res) {
            auto principal_res = access_control->require_authenticated(get_auth_header(req));
            if (!principal_res) {
                send_json_error(
                    res, principal_res.error().code, principal_res.error().message);
                return;
            }

            auto list_res = share_service->list_shares(principal_res.value());
            if (!list_res) {
                send_json_error(res, list_res.error().code, list_res.error().message);
                return;
            }

            nlohmann::json arr = nlohmann::json::array();
            for (const auto& s : list_res.value()) {
                arr.push_back(share_summary_to_json(s));
            }
            send_json_success(res, 200, {{"shares", arr}});
        });

    // GET /api/v1/shares/received (shares sent to current user)
    http.Get(
        common::protocol::kSharesReceivedEndpoint,
        [share_service, access_control](const httplib::Request& req, httplib::Response& res) {
            auto principal_res = access_control->require_authenticated(get_auth_header(req));
            if (!principal_res) {
                send_json_error(
                    res, principal_res.error().code, principal_res.error().message);
                return;
            }

            auto list_res = share_service->list_received_shares(principal_res.value());
            if (!list_res) {
                send_json_error(res, list_res.error().code, list_res.error().message);
                return;
            }

            nlohmann::json arr = nlohmann::json::array();
            for (const auto& s : list_res.value()) {
                arr.push_back(share_summary_to_json(s));
            }
            send_json_success(res, 200, {{"shares", arr}});
        });

    // GET /api/v1/shares/<share_id>/logs
    http.Get(
        R"(/api/v1/shares/([A-Za-z0-9_-]+)/logs)",
        [share_service, access_control](const httplib::Request& req, httplib::Response& res) {
            auto principal_res = access_control->require_authenticated(get_auth_header(req));
            if (!principal_res) {
                send_json_error(
                    res, principal_res.error().code, principal_res.error().message);
                return;
            }

            const std::string share_id = req.matches[1].str();
            auto logs_res = share_service->list_share_logs(principal_res.value(), share_id);
            if (!logs_res) {
                send_json_error(res, logs_res.error().code, logs_res.error().message);
                return;
            }

            nlohmann::json arr = nlohmann::json::array();
            for (const auto& entry : logs_res.value()) {
                arr.push_back({
                    {"log_id", entry.log_id},
                    {"share_id", entry.share_id},
                    {"accessor_user_id", entry.accessor_user_id},
                    {"accessor_username", entry.accessor_username},
                    {"outcome", entry.outcome},
                    {"accessed_at", entry.accessed_at}
                });
            }
            send_json_success(res, 200, {{"share_id", share_id}, {"logs", arr}});
        });

    // GET /api/v1/shares/<share_id>/binary (Zero-Base64 raw binary ciphertext share access)
    http.Get(
        R"(/api/v1/shares/([A-Za-z0-9_-]+)/binary)",
        [share_service, access_control](const httplib::Request& req, httplib::Response& res) {
            auto principal_res = access_control->require_authenticated(get_auth_header(req));
            if (!principal_res) {
                send_json_error(
                    res, principal_res.error().code, principal_res.error().message);
                return;
            }

            const std::string share_id = req.matches[1].str();
            auto open_res = share_service->open_share(principal_res.value(), share_id);
            if (!open_res) {
                send_json_error(res, open_res.error().code, open_res.error().message);
                return;
            }

            const auto& p = open_res.value();
            res.status = 200;
            res.set_header("X-NoteShare-Share-Id", p.share_id);
            res.set_header("X-NoteShare-Note-Id", p.note_id);
            res.set_header("X-NoteShare-Owner", p.owner_username);
            res.set_header("X-NoteShare-Recipient", p.recipient_username);
            res.set_header(
                "X-NoteShare-Filename-B64",
                common::base64url_encode_string(p.original_filename));
            res.set_header("X-NoteShare-File-Size", std::to_string(p.file_size));
            res.set_header(
                "X-NoteShare-Eph-PubKey", common::base64url_encode(p.eph_public_key));
            res.set_header(
                "X-NoteShare-Share-Salt", common::base64url_encode(p.share_salt));
            res.set_header(
                "X-NoteShare-Wrapped-Key", common::base64url_encode(p.wrapped_note_key));
            res.set_header("X-NoteShare-Expires-At", std::to_string(p.expires_at));
            if (p.max_uses.has_value()) {
                res.set_header("X-NoteShare-Max-Uses", std::to_string(*p.max_uses));
            }
            res.set_header("X-NoteShare-Access-Count", std::to_string(p.access_count));
            res.set_header("X-NoteShare-Created-At", std::to_string(p.created_at));
            res.set_content(
                reinterpret_cast<const char*>(p.encrypted_blob.data()),
                p.encrypted_blob.size(),
                common::protocol::kOctetStreamContentType);
        });

    // GET /api/v1/shares/<share_id>
    http.Get(
        R"(/api/v1/shares/([A-Za-z0-9_-]+))",
        [share_service, access_control](const httplib::Request& req, httplib::Response& res) {
            auto principal_res = access_control->require_authenticated(get_auth_header(req));
            if (!principal_res) {
                send_json_error(
                    res, principal_res.error().code, principal_res.error().message);
                return;
            }

            const std::string share_id = req.matches[1].str();
            auto open_res = share_service->open_share(principal_res.value(), share_id);
            if (!open_res) {
                send_json_error(res, open_res.error().code, open_res.error().message);
                return;
            }

            const auto& p = open_res.value();
            nlohmann::json resp = {
                {"share_id", p.share_id},
                {"note_id", p.note_id},
                {"owner_username", p.owner_username},
                {"recipient_username", p.recipient_username},
                {"original_filename", p.original_filename},
                {"file_size", p.file_size},
                {"eph_public_key", common::base64url_encode(p.eph_public_key)},
                {"share_salt", common::base64url_encode(p.share_salt)},
                {"wrapped_note_key", common::base64url_encode(p.wrapped_note_key)},
                {"encrypted_blob", common::base64url_encode(p.encrypted_blob)},
                {"expires_at", p.expires_at},
                {"access_count", p.access_count},
                {"created_at", p.created_at}
            };
            if (p.max_uses.has_value()) {
                resp["max_uses"] = *p.max_uses;
            } else {
                resp["max_uses"] = nullptr;
            }
            send_json_success(res, 200, resp);
        });

    // POST /api/v1/shares/purge
    http.Post(
        common::protocol::kSharesPurgeEndpoint,
        [share_service, access_control](const httplib::Request& req, httplib::Response& res) {
            auto principal_res = access_control->require_authenticated(get_auth_header(req));
            if (!principal_res) {
                send_json_error(
                    res, principal_res.error().code, principal_res.error().message);
                return;
            }

            auto purge_res = share_service->purge_expired_shares(principal_res.value());
            if (!purge_res) {
                send_json_error(res, purge_res.error().code, purge_res.error().message);
                return;
            }

            send_json_success(res, 200, {{"purged_count", purge_res.value()}});
        });

    // DELETE /api/v1/shares/<share_id>
    http.Delete(
        R"(/api/v1/shares/([A-Za-z0-9_-]+))",
        [share_service, access_control](const httplib::Request& req, httplib::Response& res) {
            auto principal_res = access_control->require_authenticated(get_auth_header(req));
            if (!principal_res) {
                send_json_error(
                    res, principal_res.error().code, principal_res.error().message);
                return;
            }

            const std::string share_id = req.matches[1].str();
            auto rev_res = share_service->revoke_share(principal_res.value(), share_id);
            if (!rev_res) {
                send_json_error(res, rev_res.error().code, rev_res.error().message);
                return;
            }

            send_json_success(res, 200, {
                {"share_id", share_id},
                {"revoked", true},
                {"revoked_at", rev_res.value()}
            });
        });
}

}  // namespace noteshare::server
