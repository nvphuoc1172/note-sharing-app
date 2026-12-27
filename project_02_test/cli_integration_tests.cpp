#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

#ifndef _WIN32
#include <sys/wait.h>
#endif

#include "noteshare/client/api_client.hpp"
#include "noteshare/client/session_store.hpp"
#include "noteshare/server/app_server.hpp"
#include "test_framework.hpp"

using namespace noteshare;

namespace {

struct TempDirGuard {
    std::filesystem::path dir;
    explicit TempDirGuard(const std::string& tag) {
        dir = std::filesystem::temp_directory_path() / ("noteshare_cli_" + tag);
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
    }
    ~TempDirGuard() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

// Sets (or, when empty, removes) the password variable inherited by the child note_cli.
void set_password_env(const std::string& utf8) {
#ifdef _WIN32
    _wputenv_s(L"NOTESHARE_PASSWORD", std::filesystem::u8path(utf8).wstring().c_str());
#else
    if (utf8.empty()) {
        unsetenv("NOTESHARE_PASSWORD");
    } else {
        setenv("NOTESHARE_PASSWORD", utf8.c_str(), 1);
    }
#endif
}

// Runs the real note_cli executable through its command line, exactly as a user would.
class CliRunner {
public:
    CliRunner(const std::filesystem::path& dir, int port)
        : output_path_(dir / "output.txt"),
          prefix_(
              std::string("\"") + NOTESHARE_CLI_PATH + "\" --server http://127.0.0.1:" +
              std::to_string(port) + " --session-file \"" + (dir / "session.json").u8string() +
              "\" ") {}

    int run(const std::string& utf8_args) {
        const std::string command =
            prefix_ + utf8_args + " > \"" + output_path_.u8string() + "\" 2>&1";
#ifdef _WIN32
        // cmd.exe strips one outer pair of quotes from the whole command.
        return _wsystem(std::filesystem::u8path("\"" + command + "\"").wstring().c_str());
#else
        const int status = std::system(command.c_str());
        return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
#endif
    }

    std::string output() const {
        std::ifstream in(output_path_, std::ios::binary);
        return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    }

private:
    std::filesystem::path output_path_;
    std::string prefix_;
};

server::ServerConfig make_test_config(const std::filesystem::path& dir) {
    server::ServerConfig cfg;
    cfg.host = "127.0.0.1";
    cfg.db_path = (dir / "server.db").string();
    cfg.blobs_dir = (dir / "blobs").string();
    cfg.jwt_secret = "cli-integration-test-jwt-secret-key-at-least-32-bytes!";
    cfg.password_pepper = "cli-integration-test-server-pepper-2026";
    cfg.pbkdf2_iterations = 10000;
    return cfg;
}

std::string read_text(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary);
    REQUIRE_TRUE(in.good());
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

// "bai tap so 1.txt" with Vietnamese diacritics; U+1EAD and U+1ED1 are not in code page 1252.
const std::string kVietnameseName = "b\xC3\xA0i t\xE1\xBA\xADp s\xE1\xBB\x91 1.txt";

}  // namespace

TEST_CASE(cli_uploads_lists_and_downloads_vietnamese_file_names) {
    TempDirGuard tmp("vietnamese_names");
    auto srv_res = server::AppServer::create(make_test_config(tmp.dir));
    REQUIRE_TRUE(srv_res.is_ok());
    const int port = srv_res.value()->start_background_ephemeral().value();
    CliRunner cli(tmp.dir, port);

    set_password_env("AlicePass_2026!");
    REQUIRE_EQ(cli.run("register --user alice"), 0);
    REQUIRE_EQ(cli.run("login --user alice"), 0);

    const auto source = tmp.dir / std::filesystem::u8path(kVietnameseName);
    const std::string content = "secret note body";
    std::ofstream(source, std::ios::binary) << content;
    REQUIRE_EQ(cli.run("upload --file \"" + source.u8string() + "\""), 0);

    auto session = client::SessionStore(tmp.dir / "session.json").load();
    REQUIRE_TRUE(session.is_ok() && session.value().has_value());
    client::ApiClient api("http://127.0.0.1:" + std::to_string(port));
    auto notes = api.list_notes(session.value()->access_token);
    REQUIRE_TRUE(notes.is_ok());
    REQUIRE_EQ(notes.value().size(), std::size_t{1});
    REQUIRE_EQ(notes.value()[0].original_filename, kVietnameseName);

    REQUIRE_EQ(cli.run("list"), 0);
    REQUIRE_TRUE(cli.output().find(kVietnameseName) != std::string::npos);

    const auto restored = tmp.dir / std::filesystem::u8path("restored " + kVietnameseName);
    REQUIRE_EQ(
        cli.run("download --note " + notes.value()[0].note_id + " --out \"" +
                restored.u8string() + "\""),
        0);
    REQUIRE_EQ(read_text(restored), content);

    // A missing file is an ordinary error, not a crash.
    REQUIRE_EQ(cli.run("upload --file \"" + restored.u8string() + ".missing\""), 1);
    REQUIRE_TRUE(cli.output().find("[ERROR]") != std::string::npos);

    set_password_env("");
    srv_res.value()->stop();
}

TEST_CASE(cli_reads_the_same_non_ascii_password_from_argument_and_environment) {
    TempDirGuard tmp("vietnamese_password");
    auto srv_res = server::AppServer::create(make_test_config(tmp.dir));
    REQUIRE_TRUE(srv_res.is_ok());
    const int port = srv_res.value()->start_background_ephemeral().value();
    CliRunner cli(tmp.dir, port);

    const std::string password = "M\xE1\xBA\xADtKh\xE1\xBA\xA9u_2026!";
    set_password_env("");
    REQUIRE_EQ(cli.run("register --user bob --password \"" + password + "\""), 0);
    set_password_env(password);
    REQUIRE_EQ(cli.run("login --user bob"), 0);
    // The diacritics count: the ASCII look-alike must not be accepted.
    set_password_env("MatKhau_2026!");
    REQUIRE_NE(cli.run("login --user bob"), 0);

    set_password_env("");
    srv_res.value()->stop();
}

int main() {
    return noteshare::testing::run_all_tests("cli_integration_tests");
}
