#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include "noteshare/auth/auth_service.hpp"
#include "noteshare/common/error.hpp"

namespace noteshare::access_control {

/**
 * Authorization & resource ownership guard (AUTH-02).
 * Shared across Auth, Notes (Phong - APP-02), and Sharing (Phuoc - SHARE-02)
 * so every protected endpoint enforces Bearer authentication and ownership
 * consistently.
 */
class AccessControl {
public:
    explicit AccessControl(std::shared_ptr<auth::AuthService> auth_service);

    static common::Result<std::string> extract_bearer_token(
        std::string_view authorization_header);

    common::Result<auth::AuthenticatedPrincipal> require_authenticated(
        std::string_view authorization_header) const;

    static common::Result<void> require_resource_owner(
        const auth::AuthenticatedPrincipal& caller,
        std::int64_t resource_owner_user_id,
        std::string_view resource_label = "resource");

    common::Result<auth::AuthenticatedPrincipal> authenticate_and_require_owner(
        std::string_view authorization_header,
        std::int64_t resource_owner_user_id,
        std::string_view resource_label = "resource") const;

private:
    std::shared_ptr<auth::AuthService> auth_service_;
};

}  // namespace noteshare::access_control
