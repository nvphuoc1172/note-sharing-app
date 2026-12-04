#include "noteshare/access_control/access_control.hpp"

#include <cctype>
#include <utility>

namespace noteshare::access_control {

namespace {

bool starts_with_bearer_case_insensitive(std::string_view s) noexcept {
    static constexpr std::string_view kScheme = "bearer ";
    if (s.size() <= kScheme.size()) {
        return false;
    }
    for (std::size_t i = 0; i < kScheme.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(s[i])) != kScheme[i]) {
            return false;
        }
    }
    return true;
}

}  // namespace

AccessControl::AccessControl(std::shared_ptr<auth::AuthService> auth_service)
    : auth_service_(std::move(auth_service)) {}

common::Result<std::string> AccessControl::extract_bearer_token(
    std::string_view authorization_header) {
    // Trim leading/trailing spaces
    while (!authorization_header.empty() &&
           authorization_header.front() == ' ') {
        authorization_header.remove_prefix(1);
    }
    while (!authorization_header.empty() &&
           authorization_header.back() == ' ') {
        authorization_header.remove_suffix(1);
    }

    if (!starts_with_bearer_case_insensitive(authorization_header)) {
        return common::Result<std::string>::fail(
            common::ErrorCode::Unauthorized,
            "Missing or malformed Authorization Bearer header");
    }

    std::string_view token = authorization_header.substr(7);
    while (!token.empty() && token.front() == ' ') {
        token.remove_prefix(1);
    }

    if (token.empty() || token.find(' ') != std::string_view::npos) {
        return common::Result<std::string>::fail(
            common::ErrorCode::Unauthorized,
            "Bearer token is empty or contains invalid whitespace");
    }

    return common::Result<std::string>::ok(std::string(token));
}

common::Result<auth::AuthenticatedPrincipal> AccessControl::require_authenticated(
    std::string_view authorization_header) const {
    if (!auth_service_) {
        return common::Result<auth::AuthenticatedPrincipal>::fail(
            common::ErrorCode::InternalError, "AuthService is not configured");
    }

    auto token_res = extract_bearer_token(authorization_header);
    if (!token_res) {
        return common::Result<auth::AuthenticatedPrincipal>::fail(
            token_res.error().code, token_res.error().message);
    }

    return auth_service_->authenticate_token(token_res.value());
}

common::Result<void> AccessControl::require_resource_owner(
    const auth::AuthenticatedPrincipal& caller,
    std::int64_t resource_owner_user_id,
    std::string_view resource_label) {
    if (caller.user_id <= 0 || resource_owner_user_id <= 0 ||
        caller.user_id != resource_owner_user_id) {
        return common::Result<void>::fail(
            common::ErrorCode::Forbidden,
            "Access denied: caller does not own this " + std::string(resource_label));
    }
    return common::Result<void>::ok();
}

common::Result<auth::AuthenticatedPrincipal>
AccessControl::authenticate_and_require_owner(
    std::string_view authorization_header,
    std::int64_t resource_owner_user_id,
    std::string_view resource_label) const {
    auto auth_res = require_authenticated(authorization_header);
    if (!auth_res) {
        return auth_res;
    }

    auto own_res = require_resource_owner(
        auth_res.value(), resource_owner_user_id, resource_label);
    if (!own_res) {
        return common::Result<auth::AuthenticatedPrincipal>::fail(
            own_res.error().code, own_res.error().message);
    }

    return auth_res;
}

}  // namespace noteshare::access_control
