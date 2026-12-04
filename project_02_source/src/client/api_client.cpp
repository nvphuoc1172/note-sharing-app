#include "noteshare/client/api_client.hpp"

#include <utility>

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

common::Result<auth::PublicUserInfo> ApiClient::register_user(
    std::string_view username,
    std::string_view password) const {
    auto cli = create_http_client(server_base_url_);
    const nlohmann::json req_body = {
        {"username", username},
        {"password", password}
    };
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

}  // namespace noteshare::client
