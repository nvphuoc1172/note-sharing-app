#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include "noteshare/auth/jwt_manager.hpp"
#include "noteshare/auth/password_hasher.hpp"
#include "noteshare/auth/user_repository.hpp"
#include "noteshare/common/clock.hpp"
#include "noteshare/common/error.hpp"

namespace noteshare::auth {

struct PublicUserInfo {
    std::int64_t user_id = 0;
    std::string username;
    std::int64_t created_at = 0;
};

struct AuthSession {
    PublicUserInfo user;
    std::string access_token;
    std::int64_t issued_at = 0;
    std::int64_t expires_at = 0;
};

struct AuthenticatedPrincipal {
    std::int64_t user_id = 0;
    std::string username;
    std::string token_jti;
    std::int64_t issued_at = 0;
    std::int64_t expires_at = 0;
};

class AuthService {
public:
    static constexpr std::size_t kMinUsernameLength = 3;
    static constexpr std::size_t kMaxUsernameLength = 32;
    static constexpr std::size_t kMinPasswordLength = 8;
    static constexpr std::size_t kMaxPasswordLength = 128;

    AuthService(
        std::shared_ptr<UserRepository> repository,
        PasswordHasher password_hasher,
        JwtManager jwt_manager,
        std::shared_ptr<common::IClock> clock = common::default_system_clock());

    static common::Result<void> validate_username(std::string_view username);
    static common::Result<void> validate_password(std::string_view password);

    common::Result<PublicUserInfo> register_user(
        std::string_view username,
        std::string_view password);

    common::Result<AuthSession> login(
        std::string_view username,
        std::string_view password);

    common::Result<AuthenticatedPrincipal> authenticate_token(
        std::string_view raw_jwt_token);

    common::Result<void> logout(std::string_view raw_jwt_token);

private:
    std::shared_ptr<UserRepository> repository_;
    PasswordHasher password_hasher_;
    JwtManager jwt_manager_;
    std::shared_ptr<common::IClock> clock_;
};

}  // namespace noteshare::auth
