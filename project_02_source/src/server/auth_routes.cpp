#include "noteshare/server/auth_routes.hpp"

#include <charconv>
#include <string>

#include "noteshare/common/protocol.hpp"

namespace noteshare::server {

namespace {

std::string get_authorization_header(const httplib::Request& req) {
    if (req.has_header(common::protocol::kAuthHeaderName)) {
        return req.get_header_value(common::protocol::kAuthHeaderName);
    }
    return "";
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
    res.set_content(envelope.dump(), common::protocol::kJsonContentType);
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
    res.set_content(envelope.dump(), common::protocol::kJsonContentType);
}

void register_auth_routes(
    httplib::Server& http,
    std::shared_ptr<auth::AuthService> auth_service,
    std::shared_ptr<access_control::AccessControl> access_control) {
    // POST /api/v1/auth/register
    http.Post(
        common::protocol::kAuthRegisterEndpoint,
        [auth_service](const httplib::Request& req, httplib::Response& res) {
            const auto body = nlohmann::json::parse(req.body, nullptr, false);
            if (!body.is_object() || !body.contains("username") ||
                !body["username"].is_string() || !body.contains("password") ||
                !body["password"].is_string()) {
                send_json_error(
                    res,
                    common::ErrorCode::InvalidInput,
                    "Request JSON must provide string fields 'username' and 'password'");
                return;
            }

            const std::string username = body["username"].get<std::string>();
            const std::string password = body["password"].get<std::string>();
            auto result = auth_service->register_user(username, password);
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
            if (!body.is_object() || !body.contains("username") ||
                !body["username"].is_string() || !body.contains("password") ||
                !body["password"].is_string()) {
                send_json_error(
                    res,
                    common::ErrorCode::InvalidInput,
                    "Request JSON must provide string fields 'username' and 'password'");
                return;
            }

            const std::string username = body["username"].get<std::string>();
            const std::string password = body["password"].get<std::string>();
            auto result = auth_service->login(username, password);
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
                {"expires_at", session.expires_at}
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
    // Ownership-enforced resource route (AUTH-02) demonstrating AccessControl
    // for cross-user authorization checks.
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
}

}  // namespace noteshare::server
