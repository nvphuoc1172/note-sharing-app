#pragma once

#include <filesystem>
#include <memory>
#include <thread>

#include <httplib/httplib.h>

#include "noteshare/access_control/access_control.hpp"
#include "noteshare/auth/auth_service.hpp"
#include "noteshare/common/clock.hpp"
#include "noteshare/common/error.hpp"
#include "noteshare/notes/note_repository.hpp"
#include "noteshare/notes/note_service.hpp"
#include "noteshare/server/server_config.hpp"
#include "noteshare/sharing/share_repository.hpp"
#include "noteshare/sharing/share_service.hpp"
#include "noteshare/storage/database.hpp"

namespace noteshare::server {

class AppServer {
public:
    ~AppServer();

    static common::Result<std::unique_ptr<AppServer>> create(
        const ServerConfig& config,
        std::shared_ptr<common::IClock> clock = common::default_system_clock());

    common::Result<void> run_blocking();
    common::Result<int> start_background_ephemeral();
    void stop();

    std::shared_ptr<storage::Database> database() const noexcept { return db_; }
    std::shared_ptr<auth::AuthService> auth_service() const noexcept { return auth_service_; }
    std::shared_ptr<access_control::AccessControl> access_control() const noexcept {
        return access_control_;
    }
    std::shared_ptr<notes::NoteService> note_service() const noexcept { return note_service_; }
    std::shared_ptr<sharing::ShareService> share_service() const noexcept {
        return share_service_;
    }
    const std::filesystem::path& blobs_dir() const noexcept { return blobs_dir_; }
    httplib::Server& http_server() noexcept { return http_; }

private:
    AppServer() = default;
    void configure_routes();

    ServerConfig config_;
    std::filesystem::path blobs_dir_;
    bool cleanup_temp_blobs_dir_ = false;
    std::shared_ptr<storage::Database> db_;
    std::shared_ptr<auth::UserRepository> user_repo_;
    std::shared_ptr<auth::AuthService> auth_service_;
    std::shared_ptr<access_control::AccessControl> access_control_;
    std::shared_ptr<notes::NoteRepository> note_repo_;
    std::shared_ptr<notes::NoteService> note_service_;
    std::shared_ptr<sharing::ShareRepository> share_repo_;
    std::shared_ptr<sharing::ShareService> share_service_;
    httplib::Server http_;
    std::thread background_thread_;
};

}  // namespace noteshare::server
