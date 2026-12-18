#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "noteshare/client/api_client.hpp"
#include "noteshare/client/secure_note_client.hpp"
#include "noteshare/client/session_store.hpp"
#include "noteshare/common/error.hpp"
#include "noteshare/crypto/note_crypto.hpp"

namespace {

void print_usage(const char* prog) {
    std::cout
        << "NoteShare Secure CLI Client (Lab02)\n\n"
        << "Usage:\n"
        << "  " << prog << " [global-options] <command> [command-options/args...]\n\n"
        << "Global options:\n"
        << "  --server <url>         Server URL (default: http://127.0.0.1:8080)\n"
        << "  --profile <name>       Session profile name for multi-user runs (default: default)\n"
        << "  --session-file <path>  Explicit session JSON file path (overrides --profile)\n"
        << "  --help, -h             Show this help message\n\n"
        << "Authentication commands (AUTH-01 & AUTH-02):\n"
        << "  ping                                                 Verify connectivity\n"
        << "  register --user <u> [--password <p>]                 Register account + X25519 keys\n"
        << "  register <username> <password>                       (positional shorthand)\n"
        << "  login    --user <u> [--password <p>]                 Authenticate & save session\n"
        << "  login    <username> <password>                       (positional shorthand)\n"
        << "  whoami                                               Inspect active session\n"
        << "  logout                                               Revoke token & clear local file\n\n"
        << "Encrypted note commands (CRYPT-01/02 & APP-02):\n"
        << "  upload   --file <path> [--password <p>]              Encrypt (AES-256-GCM) & upload\n"
        << "  list                                                 List your encrypted notes\n"
        << "  download --note <id> --out <path> [--password <p>]   Download & decrypt note\n"
        << "  delete   --note <id>                                 Delete note & revoke its links\n\n"
        << "Diffie-Hellman sharing commands (SHARE-01/02):\n"
        << "  share    --note <id> --to <user> --ttl <sec> [--password <p>]\n"
        << "  shares                                               List your share links\n"
        << "  unshare  --share <share_id>                          Revoke an active share link\n"
        << "  open     --url <share_url_or_id> --out <path> [--password <p>]\n\n"
        << "Note: If --password is omitted, NOTESHARE_PASSWORD env var or interactive prompt is used.\n";
}

void print_error(const noteshare::common::Error& err) {
    std::cerr << "[ERROR] (" << noteshare::common::error_code_to_string(err.code)
              << ") " << err.message << "\n";
}

std::string resolve_password(
    const std::unordered_map<std::string, std::string>& opts,
    const std::optional<std::string>& positional_fallback = std::nullopt) {
    auto it = opts.find("--password");
    if (it != opts.end() && !it->second.empty()) {
        return it->second;
    }
    if (positional_fallback.has_value() && !positional_fallback->empty()) {
        return *positional_fallback;
    }
    const char* env_pw = std::getenv("NOTESHARE_PASSWORD");
    if (env_pw != nullptr && env_pw[0] != '\0') {
        return std::string(env_pw);
    }
    std::cerr << "Password: " << std::flush;
    std::string line;
    std::getline(std::cin, line);
    return line;
}

std::optional<noteshare::client::StoredSession> require_session(
    const noteshare::client::SessionStore& store,
    const std::string& profile_name) {
    auto load_res = store.load();
    if (!load_res) {
        print_error(load_res.error());
        return std::nullopt;
    }
    if (!load_res.value().has_value()) {
        std::cerr << "[ERROR] No active local session for profile '" << profile_name
                  << "'. Run 'login' first.\n";
        return std::nullopt;
    }
    return load_res.value();
}

}  // namespace

int main(int argc, char* argv[]) {
    std::string server_url = "http://127.0.0.1:8080";
    std::string profile_name = "default";
    std::optional<std::string> explicit_session_file;
    std::string cmd;
    std::unordered_map<std::string, std::string> opts;
    std::vector<std::string> positional;

    auto is_value_flag = [](const std::string& a) {
        return a == "--server" || a == "--profile" || a == "--session-file" ||
               a == "--user" || a == "--password" || a == "--file" ||
               a == "--note" || a == "--out" || a == "--to" ||
               a == "--ttl" || a == "--share" || a == "--url";
    };

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        }
        if (is_value_flag(arg)) {
            if (i + 1 >= argc) {
                std::cerr << "Missing value for option: " << arg << "\n";
                return 1;
            }
            const std::string val = argv[++i];
            if (arg == "--server") {
                server_url = val;
            } else if (arg == "--profile") {
                profile_name = val;
            } else if (arg == "--session-file") {
                explicit_session_file = val;
            } else {
                opts[arg] = val;
            }
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "Unknown option: " << arg << "\n";
            print_usage(argv[0]);
            return 1;
        } else if (cmd.empty()) {
            cmd = arg;
        } else {
            positional.push_back(arg);
        }
    }

    if (cmd.empty()) {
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

    noteshare::client::SecureNoteClient client(server_url);

    if (cmd == "ping") {
        auto res = client.api().health_check();
        if (!res) {
            print_error(res.error());
            return 1;
        }
        std::cout << "[OK] Connected to " << client.api().server_base_url() << "\n";
        return 0;
    }

    if (cmd == "register") {
        std::string username = opts.count("--user") ? opts["--user"]
                                                    : (!positional.empty() ? positional[0] : "");
        std::optional<std::string> pos_pw =
            positional.size() >= 2 ? std::optional<std::string>(positional[1]) : std::nullopt;
        if (username.empty()) {
            std::cerr << "Usage: " << argv[0] << " register --user <name> [--password <pass>]\n";
            return 1;
        }
        std::string password = resolve_password(opts, pos_pw);
        auto res = client.register_account(username, password);
        noteshare::crypto::cleanse_string(password);
        if (!res) {
            print_error(res.error());
            return 1;
        }
        std::cout << "[OK] Registered user '" << res.value().username
                  << "' (user_id=" << res.value().user_id
                  << ", created_at=" << res.value().created_at
                  << ", X25519 keypair initialized)\n";
        return 0;
    }

    if (cmd == "login") {
        std::string username = opts.count("--user") ? opts["--user"]
                                                    : (!positional.empty() ? positional[0] : "");
        std::optional<std::string> pos_pw =
            positional.size() >= 2 ? std::optional<std::string>(positional[1]) : std::nullopt;
        if (username.empty()) {
            std::cerr << "Usage: " << argv[0] << " login --user <name> [--password <pass>]\n";
            return 1;
        }
        std::string password = resolve_password(opts, pos_pw);
        auto res = client.login_account(username, password);
        noteshare::crypto::cleanse_string(password);
        if (!res) {
            print_error(res.error());
            return 1;
        }
        auto save_res = session_store->save(res.value());
        if (!save_res) {
            print_error(save_res.error());
            return 1;
        }
        std::cout << "[OK] Logged in as '" << res.value().username
                  << "' (user_id=" << res.value().user_id
                  << ", expires_at=" << res.value().expires_at
                  << ", session=" << session_store->path().generic_string() << ")\n";
        return 0;
    }

    if (cmd == "whoami") {
        auto saved = require_session(*session_store, profile_name);
        if (!saved) {
            return 1;
        }
        noteshare::client::ApiClient session_api(saved->server_url);
        auto me_res = session_api.whoami(saved->access_token);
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

    if (cmd == "upload") {
        auto saved = require_session(*session_store, profile_name);
        if (!saved) {
            return 1;
        }
        std::string file_path = opts.count("--file") ? opts["--file"]
                                                     : (!positional.empty() ? positional[0] : "");
        if (file_path.empty()) {
            std::cerr << "Usage: " << argv[0] << " upload --file <path> [--password <pass>]\n";
            return 1;
        }
        std::string password = resolve_password(opts);
        noteshare::client::SecureNoteClient session_client(saved->server_url);
        auto res = session_client.upload_note_file(*saved, password, file_path);
        noteshare::crypto::cleanse_string(password);
        if (!res) {
            print_error(res.error());
            return 1;
        }
        std::cout << "[OK] Uploaded encrypted note '" << res.value().original_filename
                  << "' (note_id=" << res.value().note_id
                  << ", size=" << res.value().file_size
                  << ", created_at=" << res.value().created_at << ")\n";
        return 0;
    }

    if (cmd == "list") {
        auto saved = require_session(*session_store, profile_name);
        if (!saved) {
            return 1;
        }
        noteshare::client::ApiClient session_api(saved->server_url);
        auto res = session_api.list_notes(saved->access_token);
        if (!res) {
            print_error(res.error());
            return 1;
        }
        if (res.value().empty()) {
            std::cout << "(no notes)\n";
            return 0;
        }
        for (const auto& n : res.value()) {
            std::cout << n.note_id << "\t" << n.original_filename
                      << "\t" << n.file_size << " B\tcreated_at=" << n.created_at << "\n";
        }
        return 0;
    }

    if (cmd == "download") {
        auto saved = require_session(*session_store, profile_name);
        if (!saved) {
            return 1;
        }
        std::string note_id = opts.count("--note") ? opts["--note"]
                                                   : (!positional.empty() ? positional[0] : "");
        std::string out_path = opts.count("--out")
                                   ? opts["--out"]
                                   : (positional.size() >= 2 ? positional[1] : "");
        if (note_id.empty() || out_path.empty()) {
            std::cerr << "Usage: " << argv[0]
                      << " download --note <note_id> --out <path> [--password <pass>]\n";
            return 1;
        }
        std::string password = resolve_password(opts);
        noteshare::client::SecureNoteClient session_client(saved->server_url);
        auto res = session_client.download_note_to_file(*saved, password, note_id, out_path);
        noteshare::crypto::cleanse_string(password);
        if (!res) {
            print_error(res.error());
            return 1;
        }
        std::cout << "[OK] Decrypted note '" << res.value().original_filename
                  << "' -> " << out_path << " (" << res.value().file_size << " bytes)\n";
        return 0;
    }

    if (cmd == "delete") {
        auto saved = require_session(*session_store, profile_name);
        if (!saved) {
            return 1;
        }
        std::string note_id = opts.count("--note") ? opts["--note"]
                                                   : (!positional.empty() ? positional[0] : "");
        if (note_id.empty()) {
            std::cerr << "Usage: " << argv[0] << " delete --note <note_id>\n";
            return 1;
        }
        noteshare::client::ApiClient session_api(saved->server_url);
        auto res = session_api.delete_note(saved->access_token, note_id);
        if (!res) {
            print_error(res.error());
            return 1;
        }
        std::cout << "[OK] Deleted note '" << note_id
                  << "' and invalidated all associated share links.\n";
        return 0;
    }

    if (cmd == "share") {
        auto saved = require_session(*session_store, profile_name);
        if (!saved) {
            return 1;
        }
        std::string note_id = opts.count("--note") ? opts["--note"] : "";
        std::string recipient = opts.count("--to") ? opts["--to"] : "";
        std::int64_t ttl = opts.count("--ttl") ? std::atoll(opts["--ttl"].c_str()) : 0;
        if (note_id.empty() || recipient.empty() || ttl <= 0) {
            std::cerr << "Usage: " << argv[0]
                      << " share --note <note_id> --to <username> --ttl <seconds> [--password <pass>]\n";
            return 1;
        }
        std::string password = resolve_password(opts);
        noteshare::client::SecureNoteClient session_client(saved->server_url);
        auto res = session_client.share_note(*saved, password, note_id, recipient, ttl);
        noteshare::crypto::cleanse_string(password);
        if (!res) {
            print_error(res.error());
            return 1;
        }
        std::cout << "[OK] Created share link for '" << res.value().summary.recipient_username
                  << "'\n"
                  << "  share_id:   " << res.value().summary.share_id << "\n"
                  << "  share_url:  " << res.value().share_url << "\n"
                  << "  expires_at: " << res.value().summary.expires_at << "\n";
        return 0;
    }

    if (cmd == "shares") {
        auto saved = require_session(*session_store, profile_name);
        if (!saved) {
            return 1;
        }
        noteshare::client::ApiClient session_api(saved->server_url);
        auto res = session_api.list_shares(saved->access_token);
        if (!res) {
            print_error(res.error());
            return 1;
        }
        if (res.value().empty()) {
            std::cout << "(no share links)\n";
            return 0;
        }
        for (const auto& s : res.value()) {
            std::cout << s.share_id << "\tnote=" << s.note_id
                      << "\tto=" << s.recipient_username
                      << "\tstatus=" << s.status
                      << "\texpires_at=" << s.expires_at
                      << "\turl=" << saved->server_url << s.share_path << "\n";
        }
        return 0;
    }

    if (cmd == "unshare") {
        auto saved = require_session(*session_store, profile_name);
        if (!saved) {
            return 1;
        }
        std::string share_id = opts.count("--share") ? opts["--share"]
                                                     : (!positional.empty() ? positional[0] : "");
        if (share_id.empty()) {
            std::cerr << "Usage: " << argv[0] << " unshare --share <share_id>\n";
            return 1;
        }
        noteshare::client::ApiClient session_api(saved->server_url);
        auto res = session_api.revoke_share(saved->access_token, share_id);
        if (!res) {
            print_error(res.error());
            return 1;
        }
        std::cout << "[OK] Revoked share link '" << share_id
                  << "' (revoked_at=" << res.value() << ")\n";
        return 0;
    }

    if (cmd == "open") {
        auto saved = require_session(*session_store, profile_name);
        if (!saved) {
            return 1;
        }
        std::string share_url = opts.count("--url") ? opts["--url"]
                                                    : (!positional.empty() ? positional[0] : "");
        std::string out_path = opts.count("--out")
                                   ? opts["--out"]
                                   : (positional.size() >= 2 ? positional[1] : "");
        if (share_url.empty() || out_path.empty()) {
            std::cerr << "Usage: " << argv[0]
                      << " open --url <share_url_or_id> --out <path> [--password <pass>]\n";
            return 1;
        }
        std::string password = resolve_password(opts);
        noteshare::client::SecureNoteClient session_client(saved->server_url);
        auto res = session_client.open_shared_note_to_file(*saved, password, share_url, out_path);
        noteshare::crypto::cleanse_string(password);
        if (!res) {
            print_error(res.error());
            return 1;
        }
        const std::size_t bytes = res.value().plaintext.size();
        noteshare::crypto::cleanse_bytes(res.value().plaintext);
        std::cout << "[OK] Opened and decrypted shared note '" << res.value().original_filename
                  << "' -> " << out_path << " (" << bytes << " bytes)\n";
        return 0;
    }

    std::cerr << "Unknown command: " << cmd << "\n";
    print_usage(argv[0]);
    return 1;
}
