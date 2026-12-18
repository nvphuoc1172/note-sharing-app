#pragma once

#include <memory>

#include <httplib/httplib.h>

#include "noteshare/access_control/access_control.hpp"
#include "noteshare/sharing/share_service.hpp"

namespace noteshare::server {

void register_share_routes(
    httplib::Server& http,
    std::shared_ptr<sharing::ShareService> share_service,
    std::shared_ptr<access_control::AccessControl> access_control);

}  // namespace noteshare::server
