#pragma once

#include <cstdint>
#include <string>

#include "noteshare/auth/jwt_manager.hpp"
#include "noteshare/auth/password_hasher.hpp"

namespace noteshare::server {

struct ServerConfig {
    std::string host = "127.0.0.1";
    int port = 8080;
    std::string db_path = "data/noteshare_server.db";
    std::string blobs_dir;  // Optional; defaults to <db_dir>/blobs
    std::string jwt_secret;
    std::string password_pepper;
    std::int64_t token_ttl_seconds = auth::JwtManager::kDefaultTtlSeconds;
    int pbkdf2_iterations = auth::PasswordHasher::kDefaultIterations;
    bool using_dev_fallback_secrets = false;
    // The fallback secrets are published in this repository, so anyone can forge a JWT with
    // them. AppServer::create() accepts them only with this opt-in and a loopback host.
    bool allow_dev_secrets = false;

    static ServerConfig from_environment();
};

}  // namespace noteshare::server
