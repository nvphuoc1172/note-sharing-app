#pragma once

#include <memory>
#include <thread>

#include <httplib/httplib.h>

#include "noteshare/access_control/access_control.hpp"
#include "noteshare/auth/auth_service.hpp"
#include "noteshare/common/clock.hpp"
#include "noteshare/common/error.hpp"
#include "noteshare/server/server_config.hpp"
#include "noteshare/storage/database.hpp"

namespace noteshare::server {

class AppServer {
public:
    ~AppServer();

    static common::Result<std::unique_ptr<AppServer>> create(
        const ServerConfig& config,
        std::shared_ptr<common::IClock> clock = common::default_system_clock());

    /**
     * Blocking listen loop for production/CLI server runs.
     */
    common::Result<void> run_blocking();

    /**
     * Binds to an OS-assigned ephemeral port on config.host and serves in a
     * background thread (used by automated client-server integration tests).
     */
    common::Result<int> start_background_ephemeral();

    void stop();

    std::shared_ptr<storage::Database> database() const noexcept { return db_; }
    std::shared_ptr<auth::AuthService> auth_service() const noexcept { return auth_service_; }
    std::shared_ptr<access_control::AccessControl> access_control() const noexcept {
        return access_control_;
    }
    httplib::Server& http_server() noexcept { return http_; }

private:
    AppServer() = default;
    void configure_routes();

    ServerConfig config_;
    std::shared_ptr<storage::Database> db_;
    std::shared_ptr<auth::UserRepository> user_repo_;
    std::shared_ptr<auth::AuthService> auth_service_;
    std::shared_ptr<access_control::AccessControl> access_control_;
    httplib::Server http_;
    std::thread background_thread_;
};

}  // namespace noteshare::server
