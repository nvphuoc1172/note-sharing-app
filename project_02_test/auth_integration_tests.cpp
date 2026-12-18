#include "test_framework.hpp"

#include <chrono>
#include <filesystem>
#include <memory>
#include <string>

#include "noteshare/client/api_client.hpp"
#include "noteshare/client/session_store.hpp"
#include "noteshare/common/clock.hpp"
#include "noteshare/common/error.hpp"
#include "noteshare/server/app_server.hpp"

namespace {

using noteshare::client::ApiClient;
using noteshare::client::SessionStore;
using noteshare::client::StoredSession;
using noteshare::common::ErrorCode;
using noteshare::common::ManualClock;
using noteshare::server::AppServer;
using noteshare::server::ServerConfig;

struct RunningTestServer {
    std::shared_ptr<ManualClock> clock;
    std::unique_ptr<AppServer> server;
    std::string base_url;

    explicit RunningTestServer(const std::string& db_path = ":memory:") {
        clock = std::make_shared<ManualClock>(1700500000LL);
        ServerConfig cfg;
        cfg.host = "127.0.0.1";
        cfg.db_path = db_path;
        cfg.jwt_secret = "integration-test-only-hs256-jwt-secret-32b+";
        cfg.password_pepper = "integration-test-only-server-pepper";
        cfg.token_ttl_seconds = 600;
        cfg.pbkdf2_iterations = 12000;

        auto srv_res = AppServer::create(cfg, clock);
        REQUIRE_TRUE(srv_res.is_ok());
        server = std::move(srv_res.value());

        auto port_res = server->start_background_ephemeral();
        REQUIRE_TRUE(port_res.is_ok());
        base_url = "http://127.0.0.1:" + std::to_string(port_res.value());
    }

    ~RunningTestServer() {
        if (server) {
            server->stop();
        }
    }
};

struct ScopedTempDir {
    std::filesystem::path dir;

    ScopedTempDir() {
        const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        dir = std::filesystem::temp_directory_path() /
              ("noteshare_test_" + std::to_string(stamp));
        std::filesystem::create_directories(dir);
    }

    ~ScopedTempDir() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

}  // namespace

TEST_CASE(http_health_register_login_and_whoami_end_to_end) {
    RunningTestServer env;
    ApiClient client(env.base_url);

    auto health = client.health_check();
    REQUIRE_TRUE(health.is_ok() && health.value());

    auto reg = client.register_user("khanh_ha", "KhanhHaSecure#2026");
    REQUIRE_TRUE(reg.is_ok());
    REQUIRE_EQ(reg.value().username, std::string("khanh_ha"));

    auto login = client.login("khanh_ha", "KhanhHaSecure#2026");
    REQUIRE_TRUE(login.is_ok());
    REQUIRE_FALSE(login.value().access_token.empty());

    auto me = client.whoami(login.value().access_token);
    REQUIRE_TRUE(me.is_ok());
    REQUIRE_EQ(me.value().user_id, reg.value().user_id);
    REQUIRE_EQ(me.value().username, std::string("khanh_ha"));
}

TEST_CASE(http_duplicate_registration_and_invalid_credentials_are_rejected) {
    RunningTestServer env;
    ApiClient client(env.base_url);

    REQUIRE_TRUE(client.register_user("minh_nhat", "MinhNhatPass#01").is_ok());

    auto dup = client.register_user("minh_nhat", "DifferentPass#02");
    REQUIRE_FALSE(dup.is_ok());
    REQUIRE_EQ(dup.error().code, ErrorCode::AlreadyExists);

    auto bad_pwd = client.login("minh_nhat", "WrongPassword#99");
    REQUIRE_FALSE(bad_pwd.is_ok());
    REQUIRE_EQ(bad_pwd.error().code, ErrorCode::Unauthorized);

    auto bad_input = client.register_user("x", "short");
    REQUIRE_FALSE(bad_input.is_ok());
    REQUIRE_EQ(bad_input.error().code, ErrorCode::InvalidInput);
}

TEST_CASE(http_missing_tampered_expired_and_logged_out_tokens_are_rejected) {
    RunningTestServer env;
    ApiClient client(env.base_url);

    REQUIRE_TRUE(client.register_user("thanh_phong", "ThanhPhongPass#01").is_ok());
    auto session_a = client.login("thanh_phong", "ThanhPhongPass#01");
    REQUIRE_TRUE(session_a.is_ok());

    // Empty token -> Unauthorized
    REQUIRE_EQ(client.whoami("").error().code, ErrorCode::Unauthorized);

    // Tampered token -> Unauthorized
    std::string tampered = session_a.value().access_token;
    tampered[tampered.size() - 2] =
        (tampered[tampered.size() - 2] == 'x') ? 'y' : 'x';
    REQUIRE_EQ(client.whoami(tampered).error().code, ErrorCode::Unauthorized);

    // Logout revokes session_a immediately
    REQUIRE_TRUE(client.logout(session_a.value().access_token).is_ok());
    REQUIRE_EQ(
        client.whoami(session_a.value().access_token).error().code,
        ErrorCode::TokenRevoked);

    // Issue fresh session_b and advance server clock to expiration
    auto session_b = client.login("thanh_phong", "ThanhPhongPass#01");
    REQUIRE_TRUE(session_b.is_ok());
    REQUIRE_TRUE(client.whoami(session_b.value().access_token).is_ok());

    env.clock->advance_seconds(600);
    REQUIRE_EQ(
        client.whoami(session_b.value().access_token).error().code,
        ErrorCode::TokenExpired);
}

TEST_CASE(http_cross_account_resource_access_is_forbidden) {
    RunningTestServer env;
    ApiClient client(env.base_url);

    auto alice = client.register_user("alice", "AliceStrongPass#1");
    auto bob = client.register_user("bob", "BobStrongPass#2");
    REQUIRE_TRUE(alice.is_ok() && bob.is_ok());

    auto alice_login = client.login("alice", "AliceStrongPass#1");
    auto bob_login = client.login("bob", "BobStrongPass#2");
    REQUIRE_TRUE(alice_login.is_ok() && bob_login.is_ok());

    // Alice accesses Alice's own protected resource -> 200 OK
    auto self_access = client.get_user_account(
        alice_login.value().access_token, alice.value().user_id);
    REQUIRE_TRUE(self_access.is_ok());
    REQUIRE_EQ(self_access.value().user_id, alice.value().user_id);

    // Bob tries to access Alice's protected resource -> 403 FORBIDDEN
    auto cross_access = client.get_user_account(
        bob_login.value().access_token, alice.value().user_id);
    REQUIRE_FALSE(cross_access.is_ok());
    REQUIRE_EQ(cross_access.error().code, ErrorCode::Forbidden);
}

TEST_CASE(session_store_isolates_multiple_cli_profiles_on_same_machine) {
    ScopedTempDir tmp;

    auto store_alice_res = SessionStore::for_profile("alice", tmp.dir);
    auto store_bob_res = SessionStore::for_profile("bob", tmp.dir);
    REQUIRE_TRUE(store_alice_res.is_ok() && store_bob_res.is_ok());

    StoredSession s_alice{"http://127.0.0.1:8080", 1, "alice", "tok_alice", 100, 700, {}};
    StoredSession s_bob{"http://127.0.0.1:8080", 2, "bob", "tok_bob", 110, 710, {}};

    REQUIRE_TRUE(store_alice_res.value().save(s_alice).is_ok());
    REQUIRE_TRUE(store_bob_res.value().save(s_bob).is_ok());

    auto loaded_alice = store_alice_res.value().load();
    auto loaded_bob = store_bob_res.value().load();
    REQUIRE_TRUE(loaded_alice.is_ok() && loaded_alice.value().has_value());
    REQUIRE_TRUE(loaded_bob.is_ok() && loaded_bob.value().has_value());

    REQUIRE_EQ(loaded_alice.value()->username, std::string("alice"));
    REQUIRE_EQ(loaded_alice.value()->access_token, std::string("tok_alice"));
    REQUIRE_EQ(loaded_bob.value()->username, std::string("bob"));
    REQUIRE_EQ(loaded_bob.value()->access_token, std::string("tok_bob"));

    // Clearing Alice's session must not disturb Bob's session
    REQUIRE_TRUE(store_alice_res.value().clear().is_ok());
    REQUIRE_FALSE(store_alice_res.value().load().value().has_value());
    REQUIRE_TRUE(store_bob_res.value().load().value().has_value());
}

TEST_CASE(server_restart_preserves_registered_users_and_revoked_tokens) {
    ScopedTempDir tmp;
    const std::string db_file = (tmp.dir / "persistent_test.db").string();

    std::string revoked_token;
    {
        RunningTestServer first_boot(db_file);
        ApiClient client(first_boot.base_url);

        REQUIRE_TRUE(client.register_user("van_phuoc", "VanPhuocPass#2026").is_ok());
        auto login = client.login("van_phuoc", "VanPhuocPass#2026");
        REQUIRE_TRUE(login.is_ok());
        revoked_token = login.value().access_token;

        REQUIRE_TRUE(client.logout(revoked_token).is_ok());
    }

    // Restart server against the exact same SQLite database file
    {
        RunningTestServer second_boot(db_file);
        ApiClient client(second_boot.base_url);

        // Revoked token from before restart MUST remain rejected
        auto replay = client.whoami(revoked_token);
        REQUIRE_FALSE(replay.is_ok());
        REQUIRE_EQ(replay.error().code, ErrorCode::TokenRevoked);

        // Existing user can still log in after restart
        auto fresh_login = client.login("van_phuoc", "VanPhuocPass#2026");
        REQUIRE_TRUE(fresh_login.is_ok());
        REQUIRE_TRUE(client.whoami(fresh_login.value().access_token).is_ok());
    }
}

int main() {
    return noteshare::testing::run_all_tests("auth_integration_tests");
}
