#include "noteshare/server/auth_routes.hpp"

#include <charconv>
#include <optional>
#include <string>

#include "noteshare/common/encoding.hpp"
#include "noteshare/common/protocol.hpp"

namespace noteshare::server {

namespace {

std::string get_authorization_header(const httplib::Request& req) {
    if (req.has_header(common::protocol::kAuthHeaderName)) {
        return req.get_header_value(common::protocol::kAuthHeaderName);
    }
    return "";
}

std::optional<std::string> extract_password_field(const nlohmann::json& body) {
    if (body.contains("password") && body["password"].is_string()) {
        return body["password"].get<std::string>();
    }
    if (body.contains("auth_password") && body["auth_password"].is_string()) {
        return body["auth_password"].get<std::string>();
    }
    return std::nullopt;
}

// dump() throws on invalid UTF-8, which would turn one bad stored string into a permanent
// HTTP 500 for the whole listing. Substitute U+FFFD instead.
std::string serialize_envelope(const nlohmann::json& envelope) {
    return envelope.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

}  // namespace

void send_json_success(
    httplib::Response& res,
    int status_code,
    const nlohmann::json& data) {
    nlohmann::json envelope = {
        {"ok", true},
        {"data", data}
    };
    res.status = status_code;
    res.set_content(serialize_envelope(envelope), common::protocol::kJsonContentType);
}

void send_json_error(
    httplib::Response& res,
    common::ErrorCode code,
    const std::string& message) {
    nlohmann::json envelope = {
        {"ok", false},
        {"error", {
            {"code", common::error_code_to_string(code)},
            {"message", message}
        }}
    };
    res.status = common::error_code_to_http_status(code);
    res.set_content(serialize_envelope(envelope), common::protocol::kJsonContentType);
}

void register_auth_routes(
    httplib::Server& http,
    std::shared_ptr<auth::AuthService> auth_service,
    std::shared_ptr<access_control::AccessControl> access_control) {
    // POST /api/v1/auth/kdf-params
    http.Post(
        common::protocol::kAuthKdfParamsEndpoint,
        [auth_service](const httplib::Request& req, httplib::Response& res) {
            const auto body = nlohmann::json::parse(req.body, nullptr, false);
            if (!body.is_object() || !body.contains("username") ||
                !body["username"].is_string()) {
                send_json_error(
                    res,
                    common::ErrorCode::InvalidInput,
                    "Request JSON must provide string field 'username'");
                return;
            }

            auto params_res = auth_service->get_kdf_params(body["username"].get<std::string>());
            if (!params_res) {
                send_json_error(res, params_res.error().code, params_res.error().message);
                return;
            }

            send_json_success(res, 200, {
                {"kdf_salt", common::base64url_encode(params_res.value().kdf_salt)},
                {"kdf_iterations", params_res.value().kdf_iterations}
            });
        });

    // POST /api/v1/auth/register
    http.Post(
        common::protocol::kAuthRegisterEndpoint,
        [auth_service](const httplib::Request& req, httplib::Response& res) {
            const auto body = nlohmann::json::parse(req.body, nullptr, false);
            const auto pwd = body.is_object() ? extract_password_field(body) : std::nullopt;
            if (!body.is_object() || !body.contains("username") ||
                !body["username"].is_string() || !pwd.has_value()) {
                send_json_error(
                    res,
                    common::ErrorCode::InvalidInput,
                    "Request JSON must provide string fields 'username' and 'password'");
                return;
            }

            std::optional<crypto::UserKeyBundle> key_bundle;
            const bool has_any_key_field =
                body.contains("kdf_salt") || body.contains("dh_public_key") ||
                body.contains("encrypted_dh_private_key");
            if (has_any_key_field) {
                if (!body.contains("kdf_salt") || !body["kdf_salt"].is_string() ||
                    !body.contains("dh_public_key") || !body["dh_public_key"].is_string() ||
                    !body.contains("encrypted_dh_private_key") ||
                    !body["encrypted_dh_private_key"].is_string()) {
                    send_json_error(
                        res,
                        common::ErrorCode::InvalidInput,
                        "Key bundle requires base64url strings 'kdf_salt', 'dh_public_key', "
                        "and 'encrypted_dh_private_key'");
                    return;
                }

                auto salt_res = common::base64url_decode(body["kdf_salt"].get<std::string>());
                auto pub_res = common::base64url_decode(body["dh_public_key"].get<std::string>());
                auto priv_res =
                    common::base64url_decode(body["encrypted_dh_private_key"].get<std::string>());
                if (!salt_res || !pub_res || !priv_res) {
                    send_json_error(
                        res,
                        common::ErrorCode::InvalidInput,
                        "Malformed base64url encoding in key bundle fields");
                    return;
                }

                crypto::UserKeyBundle bundle;
                bundle.kdf_salt = std::move(salt_res.value());
                bundle.kdf_iterations =
                    body.value("kdf_iterations", crypto::KeyManager::kDefaultKdfIterations);
                bundle.dh_public_key = std::move(pub_res.value());
                bundle.encrypted_dh_private_key = std::move(priv_res.value());
                key_bundle = std::move(bundle);
            }

            const std::string username = body["username"].get<std::string>();
            auto result = auth_service->register_user(username, *pwd, key_bundle);
            if (!result) {
                send_json_error(res, result.error().code, result.error().message);
                return;
            }

            const auto& user = result.value();
            send_json_success(res, 201, {
                {"user_id", user.user_id},
                {"username", user.username},
                {"created_at", user.created_at}
            });
        });

    // POST /api/v1/auth/login
    http.Post(
        common::protocol::kAuthLoginEndpoint,
        [auth_service](const httplib::Request& req, httplib::Response& res) {
            const auto body = nlohmann::json::parse(req.body, nullptr, false);
            const auto pwd = body.is_object() ? extract_password_field(body) : std::nullopt;
            if (!body.is_object() || !body.contains("username") ||
                !body["username"].is_string() || !pwd.has_value()) {
                send_json_error(
                    res,
                    common::ErrorCode::InvalidInput,
                    "Request JSON must provide string fields 'username' and 'password'");
                return;
            }

            const std::string username = body["username"].get<std::string>();
            auto result = auth_service->login(username, *pwd);
            if (!result) {
                send_json_error(res, result.error().code, result.error().message);
                return;
            }

            const auto& session = result.value();
            send_json_success(res, 200, {
                {"user", {
                    {"user_id", session.user.user_id},
                    {"username", session.user.username},
                    {"created_at", session.user.created_at}
                }},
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
            });
        });

    // POST /api/v1/auth/logout
    http.Post(
        common::protocol::kAuthLogoutEndpoint,
        [auth_service](const httplib::Request& req, httplib::Response& res) {
            const std::string auth_header = get_authorization_header(req);
            auto token_res = access_control::AccessControl::extract_bearer_token(auth_header);
            if (!token_res) {
                send_json_error(res, token_res.error().code, token_res.error().message);
                return;
            }

            auto logout_res = auth_service->logout(token_res.value());
            if (!logout_res) {
                send_json_error(res, logout_res.error().code, logout_res.error().message);
                return;
            }

            send_json_success(res, 200, {{"revoked", true}});
        });

    // GET /api/v1/auth/me
    http.Get(
        common::protocol::kAuthMeEndpoint,
        [access_control](const httplib::Request& req, httplib::Response& res) {
            const std::string auth_header = get_authorization_header(req);
            auto principal_res = access_control->require_authenticated(auth_header);
            if (!principal_res) {
                send_json_error(
                    res, principal_res.error().code, principal_res.error().message);
                return;
            }

            const auto& p = principal_res.value();
            send_json_success(res, 200, {
                {"user_id", p.user_id},
                {"username", p.username},
                {"issued_at", p.issued_at},
                {"expires_at", p.expires_at}
            });
        });

    // GET /api/v1/users/<user_id>/account
    http.Get(
        R"(/api/v1/users/(\d+)/account)",
        [access_control](const httplib::Request& req, httplib::Response& res) {
            const std::string id_str = req.matches[1].str();
            std::int64_t target_user_id = 0;
            const auto* begin = id_str.data();
            const auto* end = id_str.data() + id_str.size();
            const auto [ptr, ec] = std::from_chars(begin, end, target_user_id);
            if (ec != std::errc{} || ptr != end || target_user_id <= 0) {
                send_json_error(
                    res, common::ErrorCode::InvalidInput, "Invalid user_id parameter");
                return;
            }

            const std::string auth_header = get_authorization_header(req);
            auto auth_res = access_control->authenticate_and_require_owner(
                auth_header, target_user_id, "user account");
            if (!auth_res) {
                send_json_error(res, auth_res.error().code, auth_res.error().message);
                return;
            }

            const auto& p = auth_res.value();
            send_json_success(res, 200, {
                {"user_id", p.user_id},
                {"username", p.username},
                {"expires_at", p.expires_at}
            });
        });

    // GET /api/v1/users/<username>/public-key
    http.Get(
        R"(/api/v1/users/([A-Za-z0-9_.-]+)/public-key)",
        [auth_service, access_control](const httplib::Request& req, httplib::Response& res) {
            const std::string auth_header = get_authorization_header(req);
            auto principal_res = access_control->require_authenticated(auth_header);
            if (!principal_res) {
                send_json_error(
                    res, principal_res.error().code, principal_res.error().message);
                return;
            }

            const std::string target_username = req.matches[1].str();
            auto pub_res = auth_service->get_user_public_key(target_username);
            if (!pub_res) {
                send_json_error(res, pub_res.error().code, pub_res.error().message);
                return;
            }

            const auto& info = pub_res.value();
            send_json_success(res, 200, {
                {"user_id", info.user_id},
                {"username", info.username},
                {"dh_public_key", common::base64url_encode(info.dh_public_key)}
            });
        });
}

}  // namespace noteshare::server
