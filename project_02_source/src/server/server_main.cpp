#include <csignal>
#include <cstdlib>
#include <iostream>
#include <string>

#include "noteshare/server/app_server.hpp"

namespace {

noteshare::server::AppServer* g_active_server = nullptr;

void handle_signal(int) {
    if (g_active_server != nullptr) {
        g_active_server->stop();
    }
}

void print_usage(const char* prog) {
    std::cout
        << "Usage: " << prog << " [options]\n\n"
        << "Options:\n"
        << "  --host <ip>          Bind address (default: 127.0.0.1; use 0.0.0.0 for LAN)\n"
        << "  --port <port>        Bind TCP port (default: 8080)\n"
        << "  --db <path>          SQLite database file (default: data/noteshare_server.db)\n"
        << "  --blobs-dir <dir>    Directory for encrypted .bin blobs (default: <db_dir>/blobs)\n"
        << "  --token-ttl <sec>    JWT session lifetime in seconds (default: 3600)\n"
        << "  --insecure-dev-secrets  Use the public built-in secrets (loopback demo only)\n"
        << "  --help               Show this help message\n\n"
        << "Required environment variables:\n"
        << "  NOTESHARE_JWT_SECRET       HS256 signing secret (>= 32 bytes)\n"
        << "  NOTESHARE_PASSWORD_PEPPER  Server-side password pepper\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    auto config = noteshare::server::ServerConfig::from_environment();

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else if (arg == "--host" && i + 1 < argc) {
            config.host = argv[++i];
        } else if (arg == "--port" && i + 1 < argc) {
            config.port = std::atoi(argv[++i]);
        } else if (arg == "--db" && i + 1 < argc) {
            config.db_path = argv[++i];
        } else if (arg == "--blobs-dir" && i + 1 < argc) {
            config.blobs_dir = argv[++i];
        } else if (arg == "--token-ttl" && i + 1 < argc) {
            config.token_ttl_seconds = std::atoll(argv[++i]);
        } else if (arg == "--insecure-dev-secrets") {
            config.allow_dev_secrets = true;
        } else {
            std::cerr << "Unknown or incomplete option: " << arg << "\n";
            print_usage(argv[0]);
            return 1;
        }
    }

    if (config.port <= 0 || config.port > 65535) {
        std::cerr << "Error: --port must be between 1 and 65535\n";
        return 1;
    }

    auto server_res = noteshare::server::AppServer::create(config);
    if (!server_res) {
        std::cerr << "Failed to initialize server ["
                  << noteshare::common::error_code_to_string(server_res.error().code)
                  << "]: " << server_res.error().message << "\n";
        return 1;
    }

    if (config.using_dev_fallback_secrets) {
        std::cerr << "[WARN] Running with public development secrets: anyone who has read the "
                  << "source code can forge a login token.\n";
    }

    g_active_server = server_res.value().get();
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    std::cout << "[INFO] NoteShare server listening on http://" << config.host << ":"
              << config.port << " (db: " << config.db_path
              << ", blobs: " << server_res.value()->blobs_dir().generic_string() << ")\n";

    auto run_res = server_res.value()->run_blocking();
    g_active_server = nullptr;

    if (!run_res) {
        std::cerr << "Server stopped with error: " << run_res.error().message << "\n";
        return 1;
    }

    std::cout << "[INFO] Server shut down cleanly.\n";
    return 0;
}
