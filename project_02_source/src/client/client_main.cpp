#include <iostream>
#include <optional>
#include <string>
#include <vector>

#include "noteshare/client/api_client.hpp"
#include "noteshare/client/session_store.hpp"
#include "noteshare/common/error.hpp"

namespace {

void print_usage(const char* prog) {
    std::cout
        << "NoteShare Secure CLI Client\n\n"
        << "Usage:\n"
        << "  " << prog << " [global-options] <command> [args...]\n\n"
        << "Global options:\n"
        << "  --server <url>         Server URL (default: http://127.0.0.1:8080)\n"
        << "  --profile <name>       Session profile name for multi-user runs (default: default)\n"
        << "  --session-file <path>  Explicit session JSON file path (overrides --profile)\n"
        << "  --help, -h             Show this help message\n\n"
        << "Authentication commands (AUTH-01 & AUTH-02):\n"
        << "  ping                         Verify connectivity to server\n"
        << "  register <username> <pass>   Create a new user account\n"
        << "  login <username> <pass>      Authenticate and save JWT session locally\n"
        << "  whoami                       Inspect currently authenticated session\n"
        << "  logout                       Revoke session token on server and delete local file\n\n"
        << "Upcoming module command groups:\n"
        << "  notes (upload | list | download | delete)  [Reserved for APP-02 & CRYPT-01/02]\n"
        << "  share (create | open | revoke)             [Reserved for SHARE-01/02]\n";
}

void print_error(const noteshare::common::Error& err) {
    std::cerr << "[ERROR] (" << noteshare::common::error_code_to_string(err.code)
              << ") " << err.message << "\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    std::string server_url = "http://127.0.0.1:8080";
    std::string profile_name = "default";
    std::optional<std::string> explicit_session_file;
    std::vector<std::string> positional;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else if (arg == "--server" && i + 1 < argc) {
            server_url = argv[++i];
        } else if (arg == "--profile" && i + 1 < argc) {
            profile_name = argv[++i];
        } else if (arg == "--session-file" && i + 1 < argc) {
            explicit_session_file = argv[++i];
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "Unknown or incomplete option: " << arg << "\n";
            print_usage(argv[0]);
            return 1;
        } else {
            positional.push_back(arg);
        }
    }

    if (positional.empty()) {
        print_usage(argv[0]);
        return 1;
    }

    std::optional<noteshare::client::SessionStore> session_store;
    if (explicit_session_file.has_value()) {
        session_store.emplace(*explicit_session_file);
    } else {
        auto store_res = noteshare::client::SessionStore::for_profile(profile_name);
        if (!store_res) {
            print_error(store_res.error());
            return 1;
        }
        session_store.emplace(std::move(store_res.value()));
    }

    const std::string& cmd = positional[0];
    noteshare::client::ApiClient api(server_url);

    if (cmd == "ping") {
        auto res = api.health_check();
        if (!res) {
            print_error(res.error());
            return 1;
        }
        std::cout << "[OK] Connected to " << api.server_base_url() << "\n";
        return 0;
    }

    if (cmd == "register") {
        if (positional.size() != 3) {
            std::cerr << "Usage: " << argv[0] << " register <username> <password>\n";
            return 1;
        }
        auto res = api.register_user(positional[1], positional[2]);
        if (!res) {
            print_error(res.error());
            return 1;
        }
        std::cout << "[OK] Registered user '" << res.value().username
                  << "' (user_id=" << res.value().user_id
                  << ", created_at=" << res.value().created_at << ")\n";
        return 0;
    }

    if (cmd == "login") {
        if (positional.size() != 3) {
            std::cerr << "Usage: " << argv[0] << " login <username> <password>\n";
            return 1;
        }
        auto res = api.login(positional[1], positional[2]);
        if (!res) {
            print_error(res.error());
            return 1;
        }

        noteshare::client::StoredSession stored;
        stored.server_url = api.server_base_url();
        stored.user_id = res.value().user.user_id;
        stored.username = res.value().user.username;
        stored.access_token = res.value().access_token;
        stored.issued_at = res.value().issued_at;
        stored.expires_at = res.value().expires_at;

        auto save_res = session_store->save(stored);
        if (!save_res) {
            print_error(save_res.error());
            return 1;
        }

        std::cout << "[OK] Logged in as '" << stored.username
                  << "' (user_id=" << stored.user_id
                  << ", expires_at=" << stored.expires_at
                  << ", session=" << session_store->path().generic_string() << ")\n";
        return 0;
    }

    if (cmd == "whoami") {
        auto load_res = session_store->load();
        if (!load_res) {
            print_error(load_res.error());
            return 1;
        }
        if (!load_res.value().has_value()) {
            std::cerr << "[ERROR] No active local session for profile '" << profile_name
                      << "'. Run 'login' first.\n";
            return 1;
        }

        const auto& saved = load_res.value().value();
        noteshare::client::ApiClient session_api(saved.server_url);
        auto me_res = session_api.whoami(saved.access_token);
        if (!me_res) {
            print_error(me_res.error());
            return 1;
        }

        std::cout << "[OK] Authenticated as '" << me_res.value().username
                  << "' (user_id=" << me_res.value().user_id
                  << ", issued_at=" << me_res.value().issued_at
                  << ", expires_at=" << me_res.value().expires_at << ")\n";
        return 0;
    }

    if (cmd == "logout") {
        auto load_res = session_store->load();
        if (!load_res) {
            print_error(load_res.error());
            return 1;
        }
        if (!load_res.value().has_value()) {
            std::cout << "[INFO] Already logged out (no local session file).\n";
            return 0;
        }

        const auto& saved = load_res.value().value();
        noteshare::client::ApiClient session_api(saved.server_url);
        auto logout_res = session_api.logout(saved.access_token);
        auto clear_res = session_store->clear();

        if (!logout_res) {
            std::cerr << "[WARN] Server-side token revocation returned ["
                      << noteshare::common::error_code_to_string(logout_res.error().code)
                      << "]: " << logout_res.error().message
                      << " (local session cleared).\n";
            return clear_res ? 0 : 1;
        }
        if (!clear_res) {
            print_error(clear_res.error());
            return 1;
        }

        std::cout << "[OK] Logged out '" << saved.username
                  << "' and revoked server session token.\n";
        return 0;
    }

    std::cerr << "Unknown command: " << cmd << "\n";
    print_usage(argv[0]);
    return 1;
}
