#pragma once

#include <memory>

#include <httplib/httplib.h>
#include <nlohmann/json.hpp>

#include "noteshare/access_control/access_control.hpp"
#include "noteshare/auth/auth_service.hpp"
#include "noteshare/common/error.hpp"

namespace noteshare::server {

void send_json_success(
    httplib::Response& res,
    int status_code,
    const nlohmann::json& data);

void send_json_error(
    httplib::Response& res,
    common::ErrorCode code,
    const std::string& message);

void register_auth_routes(
    httplib::Server& http,
    std::shared_ptr<auth::AuthService> auth_service,
    std::shared_ptr<access_control::AccessControl> access_control);

}  // namespace noteshare::server
