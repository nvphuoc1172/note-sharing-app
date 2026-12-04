#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include <httplib/httplib.h>
#include <nlohmann/json.hpp>

#include "noteshare/auth/auth_service.hpp"
#include "noteshare/common/error.hpp"

namespace noteshare::client {

class ApiClient {
public:
    explicit ApiClient(std::string server_base_url);

    const std::string& server_base_url() const noexcept { return server_base_url_; }

    static httplib::Headers bearer_headers(std::string_view access_token);

    common::Result<bool> health_check() const;

    common::Result<auth::PublicUserInfo> register_user(
        std::string_view username,
        std::string_view password) const;

    common::Result<auth::AuthSession> login(
        std::string_view username,
        std::string_view password) const;

    common::Result<void> logout(std::string_view access_token) const;

    common::Result<auth::AuthenticatedPrincipal> whoami(
        std::string_view access_token) const;

    common::Result<auth::AuthenticatedPrincipal> get_user_account(
        std::string_view access_token,
        std::int64_t target_user_id) const;

private:
    common::Result<nlohmann::json> parse_envelope(
        const httplib::Result& res) const;

    std::string server_base_url_;
};

}  // namespace noteshare::client
