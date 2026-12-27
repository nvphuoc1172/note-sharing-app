#include "test_framework.hpp"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "noteshare/access_control/access_control.hpp"
#include "noteshare/auth/auth_service.hpp"
#include "noteshare/auth/jwt_manager.hpp"
#include "noteshare/auth/password_hasher.hpp"
#include "noteshare/auth/user_repository.hpp"
#include "noteshare/common/clock.hpp"
#include "noteshare/common/encoding.hpp"
#include "noteshare/common/error.hpp"
#include "noteshare/storage/database.hpp"

namespace {

using noteshare::access_control::AccessControl;
using noteshare::auth::AuthService;
using noteshare::auth::JwtManager;
using noteshare::auth::PasswordHasher;
using noteshare::auth::UserRepository;
using noteshare::common::ErrorCode;
using noteshare::common::ManualClock;
using noteshare::storage::Database;

constexpr const char* kTestPepper = "unit-test-only-pepper-not-for-production";
constexpr const char* kTestJwtSecret =
    "unit-test-only-hs256-jwt-secret-32bytes-minimum!";
constexpr int kFastTestIterations = 12000;  // >= kMinAllowedIterations (10000)

struct AuthTestFixture {
    std::shared_ptr<ManualClock> clock;
    std::shared_ptr<Database> db;
    std::shared_ptr<UserRepository> repo;
    std::shared_ptr<AuthService> auth;
    std::shared_ptr<AccessControl> access;

    AuthTestFixture() {
        clock = std::make_shared<ManualClock>(1700000000LL);
        auto db_res = Database::open(":memory:");
        REQUIRE_TRUE(db_res.is_ok());
        db = db_res.value();
        repo = std::make_shared<UserRepository>(db);
        PasswordHasher hasher(kTestPepper, kFastTestIterations);
        JwtManager jwt(kTestJwtSecret, 3600, clock);
        auth = std::make_shared<AuthService>(
            repo, std::move(hasher), std::move(jwt), clock);
        access = std::make_shared<AccessControl>(auth);
    }
};

}  // namespace

TEST_CASE(base64url_and_hex_roundtrip_preserves_bytes) {
    const std::vector<std::uint8_t> sample = {
        0x00, 0x01, 0xFE, 0xFF, 0x3E, 0x3F, 0x7A, 0x9C, 0x11
    };

    const std::string hex = noteshare::common::hex_encode(sample);
    auto decoded_hex = noteshare::common::hex_decode(hex);
    REQUIRE_TRUE(decoded_hex.is_ok());
    REQUIRE_EQ(decoded_hex.value(), sample);

    const std::string b64 = noteshare::common::base64url_encode(sample);
    REQUIRE_EQ(b64.find('='), std::string::npos);
    REQUIRE_EQ(b64.find('+'), std::string::npos);
    REQUIRE_EQ(b64.find('/'), std::string::npos);

    auto decoded_b64 = noteshare::common::base64url_decode(b64);
    REQUIRE_TRUE(decoded_b64.is_ok());
    REQUIRE_EQ(decoded_b64.value(), sample);
}

TEST_CASE(utf8_validation_accepts_vietnamese_and_rejects_malformed_sequences) {
    REQUIRE_TRUE(noteshare::common::is_valid_utf8(""));
    REQUIRE_TRUE(noteshare::common::is_valid_utf8("note.txt"));
    REQUIRE_TRUE(noteshare::common::is_valid_utf8("ghi ch\xC3\xBA \xE1\xBA\xAD.txt"));
    REQUIRE_TRUE(noteshare::common::is_valid_utf8("\xF0\x9F\x94\x92"));

    REQUIRE_FALSE(noteshare::common::is_valid_utf8("ghi ch\xFA.txt"));    // CP1252 byte
    REQUIRE_FALSE(noteshare::common::is_valid_utf8("\xC3"));              // truncated
    REQUIRE_FALSE(noteshare::common::is_valid_utf8("\x80"));              // lone continuation
    REQUIRE_FALSE(noteshare::common::is_valid_utf8("\xC0\xAF"));          // overlong '/'
    REQUIRE_FALSE(noteshare::common::is_valid_utf8("\xED\xA0\x80"));      // UTF-16 surrogate
    REQUIRE_FALSE(noteshare::common::is_valid_utf8("\xF4\x90\x80\x80"));  // above U+10FFFF
}

TEST_CASE(password_hasher_generates_distinct_random_salts_and_verifies) {
    PasswordHasher hasher(kTestPepper, kFastTestIterations);

    auto h1 = hasher.hash_password("CorrectHorseBattery1!");
    auto h2 = hasher.hash_password("CorrectHorseBattery1!");
    REQUIRE_TRUE(h1.is_ok());
    REQUIRE_TRUE(h2.is_ok());

    // Two hashes of the exact same password MUST have distinct salts & outputs.
    REQUIRE_NE(h1.value().salt, h2.value().salt);
    REQUIRE_NE(h1.value().hash, h2.value().hash);

    auto v1 = hasher.verify_password("CorrectHorseBattery1!", h1.value());
    auto v2 = hasher.verify_password("CorrectHorseBattery1!", h2.value());
    REQUIRE_TRUE(v1.is_ok() && v1.value());
    REQUIRE_TRUE(v2.is_ok() && v2.value());
}

TEST_CASE(password_hasher_rejects_wrong_password_and_wrong_server_pepper) {
    PasswordHasher hasher_a("pepper-alpha-secret", kFastTestIterations);
    PasswordHasher hasher_b("pepper-bravo-secret", kFastTestIterations);

    auto record = hasher_a.hash_password("MyVaultPass#2026");
    REQUIRE_TRUE(record.is_ok());

    auto wrong_pwd = hasher_a.verify_password("WrongVaultPass#2026", record.value());
    REQUIRE_TRUE(wrong_pwd.is_ok());
    REQUIRE_FALSE(wrong_pwd.value());

    // Even with the right password and salt, missing/wrong pepper must fail.
    auto wrong_pepper = hasher_b.verify_password("MyVaultPass#2026", record.value());
    REQUIRE_TRUE(wrong_pepper.is_ok());
    REQUIRE_FALSE(wrong_pepper.value());
}

TEST_CASE(password_is_never_stored_in_plaintext_in_database) {
    AuthTestFixture fx;
    const std::string raw_password = "UniquePlainSecret_987654!";
    auto reg = fx.auth->register_user("alice", raw_password);
    REQUIRE_TRUE(reg.is_ok());

    auto stored = fx.repo->find_by_username("alice");
    REQUIRE_TRUE(stored.is_ok() && stored.value().has_value());

    const auto& hash_bytes = stored.value()->password_hash;
    const std::string hash_as_str(
        reinterpret_cast<const char*>(hash_bytes.data()), hash_bytes.size());
    REQUIRE_EQ(hash_as_str.find(raw_password), std::string::npos);
    REQUIRE_EQ(hash_bytes.size(), PasswordHasher::kHashBytes);
    REQUIRE_EQ(stored.value()->password_salt.size(), PasswordHasher::kSaltBytes);
}

TEST_CASE(register_valid_user_succeeds_and_persists_account) {
    AuthTestFixture fx;
    auto reg = fx.auth->register_user("nguyen_ha.01", "StrongPass_2026");
    REQUIRE_TRUE(reg.is_ok());
    REQUIRE_EQ(reg.value().user_id, std::int64_t{1});
    REQUIRE_EQ(reg.value().username, std::string("nguyen_ha.01"));
    REQUIRE_EQ(reg.value().created_at, std::int64_t{1700000000LL});
}

TEST_CASE(register_duplicate_username_case_insensitive_is_rejected) {
    AuthTestFixture fx;
    REQUIRE_TRUE(fx.auth->register_user("AliceUser", "StrongPass_2026").is_ok());

    auto dup_exact = fx.auth->register_user("AliceUser", "AnotherPass_2026");
    REQUIRE_FALSE(dup_exact.is_ok());
    REQUIRE_EQ(dup_exact.error().code, ErrorCode::AlreadyExists);

    auto dup_case = fx.auth->register_user("aliceuser", "AnotherPass_2026");
    REQUIRE_FALSE(dup_case.is_ok());
    REQUIRE_EQ(dup_case.error().code, ErrorCode::AlreadyExists);
}

TEST_CASE(register_invalid_username_or_weak_password_is_rejected) {
    AuthTestFixture fx;

    // Short username (< 3), invalid leading character, whitespace in username
    REQUIRE_EQ(
        fx.auth->register_user("ab", "ValidPassword123").error().code,
        ErrorCode::InvalidInput);
    REQUIRE_EQ(
        fx.auth->register_user(".badstart", "ValidPassword123").error().code,
        ErrorCode::InvalidInput);
    REQUIRE_EQ(
        fx.auth->register_user("bad space", "ValidPassword123").error().code,
        ErrorCode::InvalidInput);

    // Short password (< 8), whitespace-only password, control char in password
    REQUIRE_EQ(
        fx.auth->register_user("valid_user", "short7").error().code,
        ErrorCode::InvalidInput);
    REQUIRE_EQ(
        fx.auth->register_user("valid_user", "        ").error().code,
        ErrorCode::InvalidInput);
    REQUIRE_EQ(
        fx.auth->register_user("valid_user", "bad\npassword123").error().code,
        ErrorCode::InvalidInput);
}

TEST_CASE(login_valid_credentials_issues_verifiable_jwt) {
    AuthTestFixture fx;
    REQUIRE_TRUE(fx.auth->register_user("bob", "BobSecurePass99").is_ok());

    auto session = fx.auth->login("bob", "BobSecurePass99");
    REQUIRE_TRUE(session.is_ok());
    REQUIRE_FALSE(session.value().access_token.empty());
    REQUIRE_EQ(session.value().issued_at, std::int64_t{1700000000LL});
    REQUIRE_EQ(session.value().expires_at, std::int64_t{1700003600LL});

    auto principal = fx.auth->authenticate_token(session.value().access_token);
    REQUIRE_TRUE(principal.is_ok());
    REQUIRE_EQ(principal.value().user_id, session.value().user.user_id);
    REQUIRE_EQ(principal.value().username, std::string("bob"));
}

TEST_CASE(login_wrong_password_or_unknown_user_is_rejected_uniformly) {
    AuthTestFixture fx;
    REQUIRE_TRUE(fx.auth->register_user("charlie", "CharlieRightPass88").is_ok());

    auto wrong_pass = fx.auth->login("charlie", "CharlieWrongPass88");
    REQUIRE_FALSE(wrong_pass.is_ok());
    REQUIRE_EQ(wrong_pass.error().code, ErrorCode::Unauthorized);

    auto unknown_user = fx.auth->login("nonexistent_user", "CharlieRightPass88");
    REQUIRE_FALSE(unknown_user.is_ok());
    REQUIRE_EQ(unknown_user.error().code, ErrorCode::Unauthorized);
    REQUIRE_EQ(wrong_pass.error().message, unknown_user.error().message);
}

TEST_CASE(jwt_tampered_payload_or_signature_is_rejected) {
    AuthTestFixture fx;
    REQUIRE_TRUE(fx.auth->register_user("alice", "AliceSecret123").is_ok());
    auto login_res = fx.auth->login("alice", "AliceSecret123");
    REQUIRE_TRUE(login_res.is_ok());

    std::string tampered_sig = login_res.value().access_token;
    tampered_sig.back() = (tampered_sig.back() == 'a') ? 'b' : 'a';
    auto sig_check = fx.auth->authenticate_token(tampered_sig);
    REQUIRE_FALSE(sig_check.is_ok());
    REQUIRE_EQ(sig_check.error().code, ErrorCode::Unauthorized);

    // Replace payload with elevated uid=999 while keeping original signature
    const std::string& orig = login_res.value().access_token;
    const auto dot1 = orig.find('.');
    const auto dot2 = orig.find('.', dot1 + 1);
    const nlohmann::json forged_payload = {
        {"sub", "999"},
        {"uid", 999},
        {"usr", "admin"},
        {"iat", 1700000000LL},
        {"exp", 1700003600LL},
        {"jti", "deadbeef"}
    };
    const std::string forged_token =
        orig.substr(0, dot1 + 1) +
        noteshare::common::base64url_encode_string(forged_payload.dump()) +
        orig.substr(dot2);

    auto payload_check = fx.auth->authenticate_token(forged_token);
    REQUIRE_FALSE(payload_check.is_ok());
    REQUIRE_EQ(payload_check.error().code, ErrorCode::Unauthorized);
}

TEST_CASE(jwt_none_algorithm_attack_is_rejected) {
    auto clock = std::make_shared<ManualClock>(1700000000LL);
    JwtManager jwt(kTestJwtSecret, 3600, clock);

    const std::string none_header = noteshare::common::base64url_encode_string(
        R"({"alg":"none","typ":"JWT"})");
    const std::string payload = noteshare::common::base64url_encode_string(
        R"({"sub":"1","uid":1,"usr":"alice","iat":1700000000,"exp":1700003600,"jti":"abc"})");

    auto empty_sig = jwt.verify_token(none_header + "." + payload + ".");
    REQUIRE_FALSE(empty_sig.is_ok());
    REQUIRE_EQ(empty_sig.error().code, ErrorCode::Unauthorized);
}

TEST_CASE(jwt_expired_at_or_after_boundary_is_rejected) {
    AuthTestFixture fx;
    REQUIRE_TRUE(fx.auth->register_user("dave", "DavePass_12345").is_ok());
    auto session = fx.auth->login("dave", "DavePass_12345");
    REQUIRE_TRUE(session.is_ok());

    const std::string token = session.value().access_token;

    // 1 second before expiry (t = issued_at + 3599): MUST be valid
    fx.clock->set_unix_seconds(1700003599LL);
    REQUIRE_TRUE(fx.auth->authenticate_token(token).is_ok());

    // Exact expiry boundary (t = issued_at + 3600): MUST be rejected as expired
    fx.clock->set_unix_seconds(1700003600LL);
    auto at_boundary = fx.auth->authenticate_token(token);
    REQUIRE_FALSE(at_boundary.is_ok());
    REQUIRE_EQ(at_boundary.error().code, ErrorCode::TokenExpired);

    // After expiry (t = issued_at + 4000): MUST be rejected as expired
    fx.clock->set_unix_seconds(1700004000LL);
    auto after_boundary = fx.auth->authenticate_token(token);
    REQUIRE_FALSE(after_boundary.is_ok());
    REQUIRE_EQ(after_boundary.error().code, ErrorCode::TokenExpired);
}

TEST_CASE(logout_revokes_token_immediately_before_expiry) {
    AuthTestFixture fx;
    REQUIRE_TRUE(fx.auth->register_user("erin", "ErinPass_12345").is_ok());
    auto session = fx.auth->login("erin", "ErinPass_12345");
    REQUIRE_TRUE(session.is_ok());

    const std::string token = session.value().access_token;
    REQUIRE_TRUE(fx.auth->authenticate_token(token).is_ok());

    REQUIRE_TRUE(fx.auth->logout(token).is_ok());

    auto after_logout = fx.auth->authenticate_token(token);
    REQUIRE_FALSE(after_logout.is_ok());
    REQUIRE_EQ(after_logout.error().code, ErrorCode::TokenRevoked);
}

TEST_CASE(access_control_rejects_missing_header_and_cross_user_ownership) {
    AuthTestFixture fx;
    auto alice = fx.auth->register_user("alice", "AlicePass_1234");
    auto bob = fx.auth->register_user("bob", "BobPass_56789");
    REQUIRE_TRUE(alice.is_ok() && bob.is_ok());

    auto bob_session = fx.auth->login("bob", "BobPass_56789");
    REQUIRE_TRUE(bob_session.is_ok());

    // Missing or malformed Authorization header -> Unauthorized (401)
    REQUIRE_EQ(
        fx.access->require_authenticated("").error().code,
        ErrorCode::Unauthorized);
    REQUIRE_EQ(
        fx.access->require_authenticated("Basic dXNlcjpwYXNz").error().code,
        ErrorCode::Unauthorized);

    const std::string bob_header = "Bearer " + bob_session.value().access_token;

    // Bob accessing Bob's own resource -> Allowed
    REQUIRE_TRUE(
        fx.access->authenticate_and_require_owner(
            bob_header, bob.value().user_id, "note").is_ok());

    // Bob attempting to access Alice's resource -> Forbidden (403)
    auto cross_access = fx.access->authenticate_and_require_owner(
        bob_header, alice.value().user_id, "note");
    REQUIRE_FALSE(cross_access.is_ok());
    REQUIRE_EQ(cross_access.error().code, ErrorCode::Forbidden);
}

TEST_CASE(login_rate_limiting_locks_after_five_failures_and_resets_after_lockout) {
    AuthTestFixture fx;
    REQUIRE_TRUE(fx.auth->register_user("frank", "FrankPass_1234").is_ok());
    REQUIRE_TRUE(fx.auth->register_user("grace", "GracePass_1234").is_ok());

    // 5 consecutive failed logins within 5 minutes trigger a 60s lockout
    for (int i = 0; i < AuthService::kMaxFailedLoginAttempts; ++i) {
        auto fail_res = fx.auth->login("frank", "WrongPassword!");
        REQUIRE_FALSE(fail_res.is_ok());
        REQUIRE_EQ(fail_res.error().code, ErrorCode::Unauthorized);
    }

    // Even with the correct password, Frank is locked out for 60s (case-insensitive)
    fx.clock->set_unix_seconds(fx.clock->now_unix_seconds() + 10);
    auto locked_res = fx.auth->login("FRANK", "FrankPass_1234");
    REQUIRE_FALSE(locked_res.is_ok());
    REQUIRE_EQ(locked_res.error().code, ErrorCode::Forbidden);

    // Other users are unaffected
    REQUIRE_TRUE(fx.auth->login("grace", "GracePass_1234").is_ok());

    // Once lockout expires (> 60s), valid login succeeds and resets the counter
    fx.clock->set_unix_seconds(fx.clock->now_unix_seconds() + 51);
    REQUIRE_TRUE(fx.auth->login("frank", "FrankPass_1234").is_ok());

    // Window reset check: 3 failures, then >300s gap, then 3 more failures -> not locked
    for (int i = 0; i < 3; ++i) {
        REQUIRE_EQ(fx.auth->login("frank", "Wrong1!").error().code, ErrorCode::Unauthorized);
    }
    fx.clock->set_unix_seconds(
        fx.clock->now_unix_seconds() + AuthService::kFailedLoginWindowSeconds + 1);
    for (int i = 0; i < 3; ++i) {
        REQUIRE_EQ(fx.auth->login("frank", "Wrong2!").error().code, ErrorCode::Unauthorized);
    }
    REQUIRE_TRUE(fx.auth->login("frank", "FrankPass_1234").is_ok());
}

int main() {
    return noteshare::testing::run_all_tests("auth_unit_tests");
}
