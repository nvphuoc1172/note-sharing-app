#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "noteshare/auth/jwt_manager.hpp"
#include "noteshare/auth/password_hasher.hpp"
#include "noteshare/auth/user_repository.hpp"
#include "noteshare/common/clock.hpp"
#include "noteshare/common/error.hpp"
#include "noteshare/crypto/key_manager.hpp"

namespace noteshare::auth {

struct PublicUserInfo {
    std::int64_t user_id = 0;
    std::string username;
    std::int64_t created_at = 0;
};

struct ClientKdfParams {
    std::vector<std::uint8_t> kdf_salt;
    int kdf_iterations = crypto::KeyManager::kDefaultKdfIterations;
};

struct UserPublicKeyInfo {
    std::int64_t user_id = 0;
    std::string username;
    std::vector<std::uint8_t> dh_public_key;
};

struct AuthSession {
    PublicUserInfo user;
    std::string access_token;
    std::int64_t issued_at = 0;
    std::int64_t expires_at = 0;
    crypto::UserKeyBundle key_bundle;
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
    static constexpr int kMaxFailedLoginAttempts = 5;
    static constexpr std::int64_t kFailedLoginWindowSeconds = 300;
    static constexpr std::int64_t kLoginLockoutSeconds = 60;

    AuthService(
        std::shared_ptr<UserRepository> repository,
        PasswordHasher password_hasher,
        JwtManager jwt_manager,
        std::shared_ptr<common::IClock> clock = common::default_system_clock());

    static common::Result<void> validate_username(std::string_view username);
    static common::Result<void> validate_password(std::string_view password);
    static common::Result<void> validate_key_bundle(const crypto::UserKeyBundle& bundle);

    common::Result<PublicUserInfo> register_user(
        std::string_view username,
        std::string_view password,
        const std::optional<crypto::UserKeyBundle>& key_bundle = std::nullopt);

    common::Result<ClientKdfParams> get_kdf_params(std::string_view username);

    common::Result<AuthSession> login(
        std::string_view username,
        std::string_view password);

    common::Result<UserPublicKeyInfo> get_user_public_key(std::string_view username);

    common::Result<AuthenticatedPrincipal> authenticate_token(
        std::string_view raw_jwt_token);

    common::Result<void> logout(std::string_view raw_jwt_token);

private:
    struct LoginAttemptState {
        int consecutive_failures = 0;
        std::int64_t window_start = 0;
        std::int64_t locked_until = 0;
    };

    std::optional<std::int64_t> check_login_lockout(
        const std::string& canonical_user,
        std::int64_t now) const;
    void record_failed_login(const std::string& canonical_user, std::int64_t now);
    void clear_failed_logins(const std::string& canonical_user);

    std::shared_ptr<UserRepository> repository_;
    PasswordHasher password_hasher_;
    JwtManager jwt_manager_;
    std::shared_ptr<common::IClock> clock_;
    mutable std::mutex login_attempts_mutex_;
    std::unordered_map<std::string, LoginAttemptState> login_attempts_;
};

}  // namespace noteshare::auth
