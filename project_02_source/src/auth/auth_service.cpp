#include "noteshare/auth/auth_service.hpp"

#include <utility>

#include "noteshare/crypto/note_crypto.hpp"

namespace noteshare::auth {

namespace {

bool is_ascii_alnum(unsigned char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9');
}

bool is_allowed_username_char(unsigned char c) noexcept {
    return is_ascii_alnum(c) || c == '_' || c == '-' || c == '.';
}

}  // namespace

AuthService::AuthService(
    std::shared_ptr<UserRepository> repository,
    PasswordHasher password_hasher,
    JwtManager jwt_manager,
    std::shared_ptr<common::IClock> clock)
    : repository_(std::move(repository)),
      password_hasher_(std::move(password_hasher)),
      jwt_manager_(std::move(jwt_manager)),
      clock_(clock ? std::move(clock) : common::default_system_clock()) {}

common::Result<void> AuthService::validate_username(std::string_view username) {
    if (username.size() < kMinUsernameLength || username.size() > kMaxUsernameLength) {
        return common::Result<void>::fail(
            common::ErrorCode::InvalidInput,
            "Username must be between 3 and 32 characters");
    }

    if (!is_ascii_alnum(static_cast<unsigned char>(username.front()))) {
        return common::Result<void>::fail(
            common::ErrorCode::InvalidInput,
            "Username must start with an ASCII letter or digit");
    }

    for (char ch : username) {
        if (!is_allowed_username_char(static_cast<unsigned char>(ch))) {
            return common::Result<void>::fail(
                common::ErrorCode::InvalidInput,
                "Username may only contain letters, digits, '_', '-', and '.'");
        }
    }

    return common::Result<void>::ok();
}

common::Result<void> AuthService::validate_password(std::string_view password) {
    if (password.size() < kMinPasswordLength || password.size() > kMaxPasswordLength) {
        return common::Result<void>::fail(
            common::ErrorCode::InvalidInput,
            "Password must be between 8 and 128 characters");
    }

    bool has_non_space = false;
    for (char ch : password) {
        const auto uc = static_cast<unsigned char>(ch);
        if (uc < 0x20 || uc == 0x7F) {
            return common::Result<void>::fail(
                common::ErrorCode::InvalidInput,
                "Password must not contain control characters");
        }
        if (uc != ' ') {
            has_non_space = true;
        }
    }

    if (!has_non_space) {
        return common::Result<void>::fail(
            common::ErrorCode::InvalidInput,
            "Password must not consist solely of spaces");
    }

    return common::Result<void>::ok();
}

common::Result<void> AuthService::validate_key_bundle(const crypto::UserKeyBundle& bundle) {
    if (bundle.kdf_salt.size() != crypto::KeyManager::kSaltBytes) {
        return common::Result<void>::fail(
            common::ErrorCode::InvalidInput, "kdf_salt must be exactly 16 bytes");
    }
    if (bundle.kdf_iterations < crypto::KeyManager::kMinKdfIterations ||
        bundle.kdf_iterations > crypto::KeyManager::kMaxKdfIterations) {
        return common::Result<void>::fail(
            common::ErrorCode::InvalidInput,
            "kdf_iterations must be between 10,000 and 2,000,000");
    }
    if (bundle.dh_public_key.size() != crypto::KeyManager::kX25519KeyBytes) {
        return common::Result<void>::fail(
            common::ErrorCode::InvalidInput, "dh_public_key must be a 32-byte X25519 key");
    }
    constexpr std::size_t kExpectedWrappedPrivLen =
        crypto::AesGcmNoteCryptoEngine::kNonceBytes +
        crypto::AesGcmNoteCryptoEngine::kTagBytes +
        crypto::KeyManager::kX25519KeyBytes;
    if (bundle.encrypted_dh_private_key.size() != kExpectedWrappedPrivLen) {
        return common::Result<void>::fail(
            common::ErrorCode::InvalidInput,
            "encrypted_dh_private_key must be 60 bytes (nonce + tag + wrapped X25519 key)");
    }
    return common::Result<void>::ok();
}

common::Result<PublicUserInfo> AuthService::register_user(
    std::string_view username,
    std::string_view password,
    const std::optional<crypto::UserKeyBundle>& key_bundle) {
    if (!repository_) {
        return common::Result<PublicUserInfo>::fail(
            common::ErrorCode::InternalError, "User repository is not configured");
    }

    auto uname_check = validate_username(username);
    if (!uname_check) {
        return common::Result<PublicUserInfo>::fail(
            uname_check.error().code, uname_check.error().message);
    }

    auto pwd_check = validate_password(password);
    if (!pwd_check) {
        return common::Result<PublicUserInfo>::fail(
            pwd_check.error().code, pwd_check.error().message);
    }

    crypto::UserKeyBundle stored_bundle;
    if (key_bundle.has_value()) {
        auto bundle_check = validate_key_bundle(*key_bundle);
        if (!bundle_check) {
            return common::Result<PublicUserInfo>::fail(
                bundle_check.error().code, bundle_check.error().message);
        }
        stored_bundle = *key_bundle;
    }

    auto hash_res = password_hasher_.hash_password(password);
    if (!hash_res) {
        return common::Result<PublicUserInfo>::fail(
            hash_res.error().code, hash_res.error().message);
    }

    const std::int64_t now = clock_->now_unix_seconds();
    const auto& h = hash_res.value();
    auto created_res = repository_->create_user(
        std::string(username), h.hash, h.salt, h.iterations, now, stored_bundle);
    if (!created_res) {
        return common::Result<PublicUserInfo>::fail(
            created_res.error().code, created_res.error().message);
    }

    const auto& rec = created_res.value();
    return common::Result<PublicUserInfo>::ok(
        PublicUserInfo{rec.user_id, rec.username, rec.created_at});
}

common::Result<ClientKdfParams> AuthService::get_kdf_params(std::string_view username) {
    if (!repository_) {
        return common::Result<ClientKdfParams>::fail(
            common::ErrorCode::InternalError, "User repository is not configured");
    }
    if (username.empty() || username.size() > kMaxUsernameLength) {
        return common::Result<ClientKdfParams>::fail(
            common::ErrorCode::InvalidInput, "Username is required");
    }

    auto user_res = repository_->find_by_username(std::string(username));
    if (!user_res) {
        return common::Result<ClientKdfParams>::fail(
            user_res.error().code, user_res.error().message);
    }

    if (user_res.value().has_value() &&
        user_res.value()->key_bundle.kdf_salt.size() == crypto::KeyManager::kSaltBytes) {
        ClientKdfParams params;
        params.kdf_salt = user_res.value()->key_bundle.kdf_salt;
        params.kdf_iterations = user_res.value()->key_bundle.kdf_iterations;
        return common::Result<ClientKdfParams>::ok(std::move(params));
    }

    // Return deterministic pseudo-salt to avoid revealing whether username exists.
    ClientKdfParams fallback;
    fallback.kdf_salt = password_hasher_.derive_deterministic_salt(
        "noteshare-v1:fake-kdf-salt:" + crypto::KeyManager::canonical_username(username),
        crypto::KeyManager::kSaltBytes);
    fallback.kdf_iterations = crypto::KeyManager::kDefaultKdfIterations;
    return common::Result<ClientKdfParams>::ok(std::move(fallback));
}

common::Result<AuthSession> AuthService::login(
    std::string_view username,
    std::string_view password) {
    if (!repository_) {
        return common::Result<AuthSession>::fail(
            common::ErrorCode::InternalError, "User repository is not configured");
    }

    if (username.empty() || password.empty()) {
        return common::Result<AuthSession>::fail(
            common::ErrorCode::InvalidInput, "Username and password are required");
    }

    if (username.size() > kMaxUsernameLength || password.size() > kMaxPasswordLength) {
        password_hasher_.perform_dummy_verify("oversized_login_input_guard");
        return common::Result<AuthSession>::fail(
            common::ErrorCode::Unauthorized, "Invalid username or password");
    }

    const std::string canonical_user = crypto::KeyManager::canonical_username(username);
    const std::int64_t now = clock_->now_unix_seconds();
    if (auto remaining = check_login_lockout(canonical_user, now); remaining.has_value()) {
        return common::Result<AuthSession>::fail(
            common::ErrorCode::Forbidden,
            "Too many failed login attempts. Account temporarily locked; try again in " +
                std::to_string(*remaining) + "s");
    }

    auto user_res = repository_->find_by_username(std::string(username));
    if (!user_res) {
        return common::Result<AuthSession>::fail(
            user_res.error().code, user_res.error().message);
    }

    if (!user_res.value().has_value()) {
        password_hasher_.perform_dummy_verify(password);
        record_failed_login(canonical_user, now);
        return common::Result<AuthSession>::fail(
            common::ErrorCode::Unauthorized, "Invalid username or password");
    }

    const auto& user = user_res.value().value();
    PasswordHashRecord stored;
    stored.hash = user.password_hash;
    stored.salt = user.password_salt;
    stored.iterations = user.kdf_iterations;

    auto verify_res = password_hasher_.verify_password(password, stored);
    if (!verify_res) {
        return common::Result<AuthSession>::fail(
            verify_res.error().code, verify_res.error().message);
    }

    if (!verify_res.value()) {
        record_failed_login(canonical_user, now);
        return common::Result<AuthSession>::fail(
            common::ErrorCode::Unauthorized, "Invalid username or password");
    }

    clear_failed_logins(canonical_user);

    auto issued_res = jwt_manager_.issue_token(user.user_id, user.username);
    if (!issued_res) {
        return common::Result<AuthSession>::fail(
            issued_res.error().code, issued_res.error().message);
    }

    AuthSession session;
    session.user = PublicUserInfo{user.user_id, user.username, user.created_at};
    session.access_token = std::move(issued_res.value().token);
    session.issued_at = issued_res.value().claims.issued_at;
    session.expires_at = issued_res.value().claims.expires_at;
    session.key_bundle = user.key_bundle;
    return common::Result<AuthSession>::ok(std::move(session));
}

common::Result<UserPublicKeyInfo> AuthService::get_user_public_key(std::string_view username) {
    if (!repository_) {
        return common::Result<UserPublicKeyInfo>::fail(
            common::ErrorCode::InternalError, "User repository is not configured");
    }
    auto uname_check = validate_username(username);
    if (!uname_check) {
        return common::Result<UserPublicKeyInfo>::fail(
            uname_check.error().code, uname_check.error().message);
    }

    auto user_res = repository_->find_by_username(std::string(username));
    if (!user_res) {
        return common::Result<UserPublicKeyInfo>::fail(
            user_res.error().code, user_res.error().message);
    }
    if (!user_res.value().has_value()) {
        return common::Result<UserPublicKeyInfo>::fail(
            common::ErrorCode::NotFound, "Target user not found");
    }
    const auto& user = user_res.value().value();
    if (user.key_bundle.dh_public_key.size() != crypto::KeyManager::kX25519KeyBytes) {
        return common::Result<UserPublicKeyInfo>::fail(
            common::ErrorCode::NotFound, "Target user has not registered a DH public key");
    }

    UserPublicKeyInfo info;
    info.user_id = user.user_id;
    info.username = user.username;
    info.dh_public_key = user.key_bundle.dh_public_key;
    return common::Result<UserPublicKeyInfo>::ok(std::move(info));
}

common::Result<AuthenticatedPrincipal> AuthService::authenticate_token(
    std::string_view raw_jwt_token) {
    if (!repository_) {
        return common::Result<AuthenticatedPrincipal>::fail(
            common::ErrorCode::InternalError, "User repository is not configured");
    }

    auto claims_res = jwt_manager_.verify_token(raw_jwt_token);
    if (!claims_res) {
        return common::Result<AuthenticatedPrincipal>::fail(
            claims_res.error().code, claims_res.error().message);
    }

    const auto& claims = claims_res.value();
    auto revoked_res = repository_->is_token_revoked(claims.jti);
    if (!revoked_res) {
        return common::Result<AuthenticatedPrincipal>::fail(
            revoked_res.error().code, revoked_res.error().message);
    }
    if (revoked_res.value()) {
        return common::Result<AuthenticatedPrincipal>::fail(
            common::ErrorCode::TokenRevoked, "Session token has been revoked");
    }

    auto user_res = repository_->find_by_id(claims.user_id);
    if (!user_res) {
        return common::Result<AuthenticatedPrincipal>::fail(
            user_res.error().code, user_res.error().message);
    }
    if (!user_res.value().has_value()) {
        return common::Result<AuthenticatedPrincipal>::fail(
            common::ErrorCode::Unauthorized, "Authenticated account no longer exists");
    }

    AuthenticatedPrincipal principal;
    principal.user_id = user_res.value()->user_id;
    principal.username = user_res.value()->username;
    principal.token_jti = claims.jti;
    principal.issued_at = claims.issued_at;
    principal.expires_at = claims.expires_at;
    return common::Result<AuthenticatedPrincipal>::ok(std::move(principal));
}

common::Result<void> AuthService::logout(std::string_view raw_jwt_token) {
    auto principal_res = authenticate_token(raw_jwt_token);
    if (!principal_res) {
        return common::Result<void>::fail(
            principal_res.error().code, principal_res.error().message);
    }

    const auto& p = principal_res.value();
    return repository_->revoke_token(
        p.token_jti, p.user_id, p.expires_at, clock_->now_unix_seconds());
}

std::optional<std::int64_t> AuthService::check_login_lockout(
    const std::string& canonical_user,
    std::int64_t now) const {
    std::lock_guard<std::mutex> lock(login_attempts_mutex_);
    auto it = login_attempts_.find(canonical_user);
    if (it == login_attempts_.end()) {
        return std::nullopt;
    }
    if (it->second.locked_until > now) {
        return it->second.locked_until - now;
    }
    return std::nullopt;
}

void AuthService::record_failed_login(const std::string& canonical_user, std::int64_t now) {
    std::lock_guard<std::mutex> lock(login_attempts_mutex_);
    auto& state = login_attempts_[canonical_user];
    if (state.locked_until > 0 && now >= state.locked_until) {
        state.consecutive_failures = 0;
        state.locked_until = 0;
        state.window_start = now;
    }
    if (state.consecutive_failures == 0 || (now - state.window_start) >= kFailedLoginWindowSeconds) {
        state.window_start = now;
        state.consecutive_failures = 1;
        state.locked_until = 0;
    } else {
        ++state.consecutive_failures;
    }
    if (state.consecutive_failures >= kMaxFailedLoginAttempts) {
        state.locked_until = now + kLoginLockoutSeconds;
    }
}

void AuthService::clear_failed_logins(const std::string& canonical_user) {
    std::lock_guard<std::mutex> lock(login_attempts_mutex_);
    login_attempts_.erase(canonical_user);
}

}  // namespace noteshare::auth
