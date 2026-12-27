#include <cstdlib>
#include <exception>
#include <iostream>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

#include "noteshare/client/api_client.hpp"
#include "noteshare/client/secure_note_client.hpp"
#include "noteshare/client/session_store.hpp"
#include "noteshare/common/error.hpp"
#include "noteshare/crypto/key_manager.hpp"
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
        << "  ping, health                                         Verify server health/connectivity\n"
        << "  register --user <u> [--password <p>]                 Register account + X25519 keys\n"
        << "  register <username> <password>                       (positional shorthand)\n"
        << "  login    --user <u> [--password <p>]                 Authenticate & save session\n"
        << "  login    <username> <password>                       (positional shorthand)\n"
        << "  whoami                                               Inspect active session\n"
        << "  logout                                               Revoke token & clear local file\n\n"
        << "Encrypted note commands (CRYPT-01/02 & APP-02):\n"
        << "  upload   --file <path> [--ttl <sec>] [--password <p>] Encrypt & upload (optional TTL)\n"
        << "  list                                                 List your encrypted notes\n"
        << "  download --note <id> --out <path> [--password <p>]   Download & decrypt note\n"
        << "  delete   --note <id>                                 Delete note & revoke its links\n\n"
        << "Diffie-Hellman sharing commands (SHARE-01/02):\n"
        << "  fingerprint [--user <username>]                      Show X25519 public key fingerprint\n"
        << "  share    --note <id> --to <user> --ttl <sec> [--max-uses <n>]\n"
        << "           [--expect-fingerprint <fp>] [--password <p>]\n"
        << "  shares                                               List outgoing share links\n"
        << "  received                                             List incoming share links\n"
        << "  share-logs --share <share_id>                        Inspect access audit log for a share link\n"
        << "  unshare  --share <share_id>                          Revoke an active share link\n"
        << "  purge-shares                                         Remove expired/revoked/exhausted links\n"
        << "  open     --url <share_url_or_id> --out <path> [--password <p>]\n\n"
        << "Note: If --password is omitted, NOTESHARE_PASSWORD env var or masked interactive prompt is used.\n";
}

void print_error(const noteshare::common::Error& err) {
    std::cerr << "[ERROR] (" << noteshare::common::error_code_to_string(err.code)
              << ") " << err.message << "\n";
}

#ifdef _WIN32
std::string wide_to_utf8(const wchar_t* wide) {
    const int size = WideCharToMultiByte(CP_UTF8, 0, wide, -1, nullptr, 0, nullptr, nullptr);
    if (size <= 1) {
        return {};
    }
    std::string out(static_cast<std::size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide, -1, out.data(), size, nullptr, nullptr);
    out.pop_back();  // terminating NUL
    return out;
}

// main() receives arguments in the ANSI code page, which cannot hold every file name and is not
// the UTF-8 that std::filesystem and the server expect, so read the original UTF-16 command line.
std::vector<std::string> utf8_command_line() {
    std::vector<std::string> args;
    int count = 0;
    LPWSTR* wide = CommandLineToArgvW(GetCommandLineW(), &count);
    if (wide != nullptr) {
        for (int i = 0; i < count; ++i) {
            args.push_back(wide_to_utf8(wide[i]));
        }
        LocalFree(wide);
    }
    return args;
}

// Shows UTF-8 output correctly, then gives the user's console its own code page back.
class Utf8ConsoleOutput {
public:
    Utf8ConsoleOutput() : previous_(GetConsoleOutputCP()) { SetConsoleOutputCP(CP_UTF8); }
    ~Utf8ConsoleOutput() {
        std::cout.flush();
        if (previous_ != 0) {
            SetConsoleOutputCP(previous_);
        }
    }
    Utf8ConsoleOutput(const Utf8ConsoleOutput&) = delete;
    Utf8ConsoleOutput& operator=(const Utf8ConsoleOutput&) = delete;

private:
    UINT previous_;
};
#endif

std::string read_masked_password_from_stdin() {
    std::cerr << "Password: " << std::flush;
    std::string line;

#ifdef _WIN32
    HANDLE h_stdin = GetStdHandle(STD_INPUT_HANDLE);
    DWORD orig_mode = 0;
    const bool is_console =
        (h_stdin != INVALID_HANDLE_VALUE && h_stdin != nullptr &&
         GetConsoleMode(h_stdin, &orig_mode) != 0);
    if (is_console) {
        SetConsoleMode(h_stdin, orig_mode & ~static_cast<DWORD>(ENABLE_ECHO_INPUT));
    }
    std::getline(std::cin, line);
    if (is_console) {
        SetConsoleMode(h_stdin, orig_mode);
        std::cerr << "\n";
    }
#else
    struct termios orig_term {};
    const bool is_tty = (isatty(STDIN_FILENO) != 0 && tcgetattr(STDIN_FILENO, &orig_term) == 0);
    if (is_tty) {
        struct termios no_echo = orig_term;
        no_echo.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        tcsetattr(STDIN_FILENO, TCSANOW, &no_echo);
    }
    std::getline(std::cin, line);
    if (is_tty) {
        tcsetattr(STDIN_FILENO, TCSANOW, &orig_term);
        std::cerr << "\n";
    }
#endif

    if (!line.empty() && line.back() == '\r') {
        line.pop_back();
    }
    return line;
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
#ifdef _WIN32
    const wchar_t* env_pw = _wgetenv(L"NOTESHARE_PASSWORD");
    if (env_pw != nullptr && env_pw[0] != L'\0') {
        return wide_to_utf8(env_pw);
    }
#else
    const char* env_pw = std::getenv("NOTESHARE_PASSWORD");
    if (env_pw != nullptr && env_pw[0] != '\0') {
        return std::string(env_pw);
    }
#endif
    return read_masked_password_from_stdin();
}

std::optional<std::int64_t> parse_strict_positive_int64(const std::string& raw) {
    if (raw.empty()) {
        return std::nullopt;
    }
    char* end_ptr = nullptr;
    const long long val = std::strtoll(raw.c_str(), &end_ptr, 10);
    if (end_ptr == raw.c_str() || *end_ptr != '\0' || val <= 0) {
        return std::nullopt;
    }
    return static_cast<std::int64_t>(val);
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

int run_cli(int argc, char* argv[]) {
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
               a == "--ttl" || a == "--max-uses" || a == "--max-views" ||
               a == "--expect-fingerprint" || a == "--share" || a == "--url";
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

    if (cmd == "ping" || cmd == "health") {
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
        if (saved->key_bundle.dh_public_key.size() == noteshare::crypto::KeyManager::kX25519KeyBytes) {
            auto fp_res = noteshare::crypto::KeyManager::public_key_fingerprint(
                saved->key_bundle.dh_public_key);
            if (fp_res) {
                std::cout << "  x25519_fingerprint: " << fp_res.value() << "\n";
            }
        }
        return 0;
    }

    if (cmd == "fingerprint") {
        auto saved = require_session(*session_store, profile_name);
        if (!saved) {
            return 1;
        }
        std::string target_user = opts.count("--user")
                                      ? opts["--user"]
                                      : (!positional.empty() ? positional[0] : "");
        if (target_user.empty()) {
            auto fp_res = noteshare::crypto::KeyManager::public_key_fingerprint(
                saved->key_bundle.dh_public_key);
            if (!fp_res) {
                print_error(fp_res.error());
                return 1;
            }
            std::cout << "[OK] Local X25519 public key fingerprint for '" << saved->username
                      << "':\n  " << fp_res.value() << "\n";
            return 0;
        }

        noteshare::client::ApiClient session_api(saved->server_url);
        auto pub_res = session_api.get_user_public_key(saved->access_token, target_user);
        if (!pub_res) {
            print_error(pub_res.error());
            return 1;
        }
        auto fp_res = noteshare::crypto::KeyManager::public_key_fingerprint(
            pub_res.value().dh_public_key);
        if (!fp_res) {
            print_error(fp_res.error());
            return 1;
        }
        std::cout << "[OK] Server-reported X25519 public key fingerprint for '"
                  << pub_res.value().username << "':\n  " << fp_res.value() << "\n"
                  << "  (Verify out-of-band with recipient before passing --expect-fingerprint.)\n";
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
            std::cerr << "Usage: " << argv[0]
                      << " upload --file <path> [--ttl <seconds>] [--password <pass>]\n";
            return 1;
        }
        std::optional<std::int64_t> ttl;
        if (opts.count("--ttl")) {
            ttl = parse_strict_positive_int64(opts["--ttl"]);
            if (!ttl.has_value()) {
                std::cerr << "[ERROR] (INVALID_INPUT) --ttl must be a positive integer\n";
                return 1;
            }
        }
        std::string password = resolve_password(opts);
        noteshare::client::SecureNoteClient session_client(saved->server_url);
        auto res = session_client.upload_note_file(*saved, password, file_path, ttl);
        noteshare::crypto::cleanse_string(password);
        if (!res) {
            print_error(res.error());
            return 1;
        }
        std::cout << "[OK] Uploaded encrypted note '" << res.value().original_filename
                  << "' (note_id=" << res.value().note_id
                  << ", size=" << res.value().file_size
                  << ", created_at=" << res.value().created_at;
        if (res.value().expires_at.has_value()) {
            std::cout << ", auto_delete_at=" << *res.value().expires_at;
        }
        std::cout << ")\n";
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
                      << "\t" << n.file_size << " B\tcreated_at=" << n.created_at;
            if (n.expires_at.has_value()) {
                std::cout << "\texpires_at=" << *n.expires_at;
            }
            std::cout << "\n";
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
        auto ttl_opt = opts.count("--ttl") ? parse_strict_positive_int64(opts["--ttl"])
                                           : std::optional<std::int64_t>{};
        if (note_id.empty() || recipient.empty() || !ttl_opt.has_value()) {
            std::cerr << "Usage: " << argv[0]
                      << " share --note <note_id> --to <username> --ttl <seconds>"
                      << " [--max-uses <n>] [--expect-fingerprint <fp>] [--password <pass>]\n";
            return 1;
        }

        std::optional<std::int64_t> max_uses;
        const std::string max_flag =
            opts.count("--max-uses") ? "--max-uses" : (opts.count("--max-views") ? "--max-views" : "");
        if (!max_flag.empty()) {
            max_uses = parse_strict_positive_int64(opts[max_flag]);
            if (!max_uses.has_value()) {
                std::cerr << "[ERROR] (INVALID_INPUT) " << max_flag << " must be a positive integer\n";
                return 1;
            }
        }

        std::optional<std::string_view> expected_fp;
        if (opts.count("--expect-fingerprint") && !opts["--expect-fingerprint"].empty()) {
            expected_fp = opts["--expect-fingerprint"];
        }

        std::string password = resolve_password(opts);
        noteshare::client::SecureNoteClient session_client(saved->server_url);
        auto res = session_client.share_note(
            *saved, password, note_id, recipient, *ttl_opt, max_uses, expected_fp);
        noteshare::crypto::cleanse_string(password);
        if (!res) {
            print_error(res.error());
            return 1;
        }
        std::cout << "[OK] Created share link for '" << res.value().summary.recipient_username
                  << "'\n"
                  << "  share_id:     " << res.value().summary.share_id << "\n"
                  << "  share_url:    " << res.value().share_url << "\n"
                  << "  expires_at:   " << res.value().summary.expires_at << "\n"
                  << "  max_uses:     "
                  << (res.value().summary.max_uses.has_value()
                          ? std::to_string(*res.value().summary.max_uses)
                          : "unlimited")
                  << "\n"
                  << "  recipient_fp: " << res.value().recipient_fingerprint << "\n";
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
            const std::string max_str =
                s.max_uses.has_value() ? std::to_string(*s.max_uses) : "inf";
            std::cout << s.share_id << "\tnote=" << s.note_id
                      << "\tto=" << s.recipient_username
                      << "\tstatus=" << s.status
                      << "\tuses=" << s.access_count << "/" << max_str
                      << "\texpires_at=" << s.expires_at
                      << "\turl=" << saved->server_url << s.share_path << "\n";
        }
        return 0;
    }

    if (cmd == "received") {
        auto saved = require_session(*session_store, profile_name);
        if (!saved) {
            return 1;
        }
        noteshare::client::ApiClient session_api(saved->server_url);
        auto res = session_api.list_received_shares(saved->access_token);
        if (!res) {
            print_error(res.error());
            return 1;
        }
        if (res.value().empty()) {
            std::cout << "(no incoming share links)\n";
            return 0;
        }
        for (const auto& s : res.value()) {
            const std::string max_str =
                s.max_uses.has_value() ? std::to_string(*s.max_uses) : "inf";
            std::cout << s.share_id << "\tfrom=" << s.owner_username
                      << "\tfile=" << s.original_filename
                      << "\tstatus=" << s.status
                      << "\tuses=" << s.access_count << "/" << max_str
                      << "\texpires_at=" << s.expires_at
                      << "\turl=" << saved->server_url << s.share_path << "\n";
        }
        return 0;
    }

    if (cmd == "purge-shares") {
        auto saved = require_session(*session_store, profile_name);
        if (!saved) {
            return 1;
        }
        noteshare::client::ApiClient session_api(saved->server_url);
        auto res = session_api.purge_expired_shares(saved->access_token);
        if (!res) {
            print_error(res.error());
            return 1;
        }
        std::cout << "[OK] Purged " << res.value()
                  << " expired/revoked/exhausted share link(s).\n";
        return 0;
    }

    if (cmd == "share-logs") {
        auto saved = require_session(*session_store, profile_name);
        if (!saved) {
            return 1;
        }
        std::string share_id = opts.count("--share") ? opts["--share"]
                                                     : (!positional.empty() ? positional[0] : "");
        if (share_id.empty()) {
            std::cerr << "Usage: " << argv[0] << " share-logs --share <share_id>\n";
            return 1;
        }
        noteshare::client::ApiClient session_api(saved->server_url);
        auto res = session_api.list_share_logs(saved->access_token, share_id);
        if (!res) {
            print_error(res.error());
            return 1;
        }
        if (res.value().empty()) {
            std::cout << "(no access logs)\n";
            return 0;
        }
        for (const auto& entry : res.value()) {
            std::cout << "log_id=" << entry.log_id
                      << "\tuser=" << entry.accessor_username
                      << "\toutcome=" << entry.outcome
                      << "\taccessed_at=" << entry.accessed_at << "\n";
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

}  // namespace

int main(int argc, char* argv[]) {
#ifdef _WIN32
    const Utf8ConsoleOutput console_output;
    std::vector<std::string> utf8_args = utf8_command_line();
    std::vector<char*> utf8_argv;
    for (auto& arg : utf8_args) {
        utf8_argv.push_back(arg.data());
    }
    if (!utf8_argv.empty()) {
        argc = static_cast<int>(utf8_argv.size());
        utf8_argv.push_back(nullptr);
        argv = utf8_argv.data();
    }
#endif
    try {
        return run_cli(argc, argv);
    } catch (const std::exception& ex) {
        std::cerr << "[ERROR] (INTERNAL_ERROR) " << ex.what() << "\n";
        return 1;
    }
}
