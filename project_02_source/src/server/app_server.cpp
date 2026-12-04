#include "noteshare/server/app_server.hpp"

#include <cstdlib>
#include <utility>

#include "noteshare/common/protocol.hpp"
#include "noteshare/server/auth_routes.hpp"

namespace noteshare::server {

namespace {

// Local-only fallback development secrets (explicitly flagged at startup when
// NOTESHARE_JWT_SECRET or NOTESHARE_PASSWORD_PEPPER is not set in environment).
constexpr const char* kDevFallbackJwtSecret =
    "dev-only-noteshare-hs256-jwt-secret-change-in-env-2026";
constexpr const char* kDevFallbackPepper =
    "dev-only-noteshare-server-pepper-change-in-env-2026";

std::string read_env_var(const char* name) {
    const char* val = std::getenv(name);
    return val != nullptr ? std::string(val) : std::string{};
}

}  // namespace

ServerConfig ServerConfig::from_environment() {
    ServerConfig cfg;
    cfg.jwt_secret = read_env_var("NOTESHARE_JWT_SECRET");
    cfg.password_pepper = read_env_var("NOTESHARE_PASSWORD_PEPPER");

    if (cfg.jwt_secret.empty()) {
        cfg.jwt_secret = kDevFallbackJwtSecret;
        cfg.using_dev_fallback_secrets = true;
    }
    if (cfg.password_pepper.empty()) {
        cfg.password_pepper = kDevFallbackPepper;
        cfg.using_dev_fallback_secrets = true;
    }
    return cfg;
}

AppServer::~AppServer() {
    stop();
}

common::Result<std::unique_ptr<AppServer>> AppServer::create(
    const ServerConfig& config,
    std::shared_ptr<common::IClock> clock) {
    if (config.jwt_secret.size() < auth::JwtManager::kMinSecretBytes) {
        return common::Result<std::unique_ptr<AppServer>>::fail(
            common::ErrorCode::InvalidInput,
            "JWT signing secret must be at least 32 characters");
    }
    if (config.password_pepper.empty()) {
        return common::Result<std::unique_ptr<AppServer>>::fail(
            common::ErrorCode::InvalidInput,
            "Server password pepper must not be empty");
    }

    auto db_res = storage::Database::open(config.db_path);
    if (!db_res) {
        return common::Result<std::unique_ptr<AppServer>>::fail(
            db_res.error().code, db_res.error().message);
    }

    std::unique_ptr<AppServer> server(new AppServer());
    server->config_ = config;
    server->db_ = std::move(db_res.value());
    server->user_repo_ = std::make_shared<auth::UserRepository>(server->db_);

    auth::PasswordHasher hasher(config.password_pepper, config.pbkdf2_iterations);
    auth::JwtManager jwt(config.jwt_secret, config.token_ttl_seconds, clock);

    server->auth_service_ = std::make_shared<auth::AuthService>(
        server->user_repo_, std::move(hasher), std::move(jwt), clock);
    server->access_control_ =
        std::make_shared<access_control::AccessControl>(server->auth_service_);

    server->configure_routes();
    return common::Result<std::unique_ptr<AppServer>>::ok(std::move(server));
}

void AppServer::configure_routes() {
    // Allow up to 64 MiB request payloads for encrypted file uploads (APP-02).
    http_.set_payload_max_length(64 * 1024 * 1024);

    http_.Get(
        common::protocol::kHealthEndpoint,
        [](const httplib::Request&, httplib::Response& res) {
            send_json_success(res, 200, {{"status", "healthy"}});
        });

    // Member 1 (Ha): User Authentication & Access Control routes
    register_auth_routes(http_, auth_service_, access_control_);

    // Member 3 (Phong - APP-02): register_note_routes(http_, db_, access_control_)
    // Member 4 (Phuoc - SHARE-02): register_share_routes(http_, db_, access_control_)

    http_.set_error_handler([](const httplib::Request&, httplib::Response& res) {
        if (res.body.empty()) {
            if (res.status == 404) {
                send_json_error(
                    res, common::ErrorCode::NotFound, "Requested endpoint not found");
            } else if (res.status == 413) {
                send_json_error(
                    res, common::ErrorCode::InvalidInput, "Request payload too large");
            }
        }
    });
}

common::Result<void> AppServer::run_blocking() {
    if (!http_.listen(config_.host, config_.port)) {
        return common::Result<void>::fail(
            common::ErrorCode::NetworkError,
            "Failed to bind HTTP server on " + config_.host + ":" +
                std::to_string(config_.port));
    }
    return common::Result<void>::ok();
}

common::Result<int> AppServer::start_background_ephemeral() {
    const int bound_port = http_.bind_to_any_port(config_.host);
    if (bound_port <= 0) {
        return common::Result<int>::fail(
            common::ErrorCode::NetworkError,
            "Failed to bind ephemeral port on " + config_.host);
    }

    background_thread_ = std::thread([this]() {
        http_.listen_after_bind();
    });

    http_.wait_until_ready();
    return common::Result<int>::ok(bound_port);
}

void AppServer::stop() {
    if (http_.is_running()) {
        http_.stop();
    }
    if (background_thread_.joinable()) {
        background_thread_.join();
    }
}

}  // namespace noteshare::server
