#include <atomic>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include "noteshare/client/secure_note_client.hpp"
#include "noteshare/client/session_store.hpp"
#include "noteshare/common/clock.hpp"
#include "noteshare/server/app_server.hpp"
#include "test_framework.hpp"

using namespace noteshare;

namespace {

class ManualClock : public common::IClock {
public:
    explicit ManualClock(std::int64_t initial) : now_(initial) {}
    std::int64_t now_unix_seconds() const noexcept override { return now_.load(); }
    void set(std::int64_t t) { now_.store(t); }
    void advance(std::int64_t delta) { now_.fetch_add(delta); }

private:
    std::atomic<std::int64_t> now_;
};

struct TempDirGuard {
    std::filesystem::path dir;
    explicit TempDirGuard(const std::string& tag) {
        dir = std::filesystem::temp_directory_path() / ("noteshare_e2e_" + tag);
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
    }
    ~TempDirGuard() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

server::ServerConfig make_test_config(const std::filesystem::path& dir) {
    server::ServerConfig cfg;
    cfg.host = "127.0.0.1";
    cfg.db_path = (dir / "server.db").string();
    cfg.blobs_dir = (dir / "blobs").string();
    cfg.jwt_secret = "e2e-integration-test-jwt-secret-key-at-least-32-bytes!";
    cfg.password_pepper = "e2e-integration-test-server-pepper-2026";
    cfg.pbkdf2_iterations = 10000;
    cfg.token_ttl_seconds = 3600;
    return cfg;
}

std::vector<std::uint8_t> read_all_bytes(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary | std::ios::ate);
    REQUIRE_TRUE(in.good());
    const auto sz = in.tellg();
    in.seekg(0, std::ios::beg);
    std::vector<std::uint8_t> out(static_cast<std::size_t>(sz), 0);
    if (sz > 0) {
        in.read(reinterpret_cast<char*>(out.data()), sz);
    }
    return out;
}

}  // namespace

TEST_CASE(e2e_personal_encrypted_note_upload_list_download_and_zero_knowledge_disk_check) {
    TempDirGuard tmp("personal_crud");
    auto clock = std::make_shared<ManualClock>(1765000000);
    auto srv_res = server::AppServer::create(make_test_config(tmp.dir), clock);
    REQUIRE_TRUE(srv_res.is_ok());
    auto port_res = srv_res.value()->start_background_ephemeral();
    REQUIRE_TRUE(port_res.is_ok());

    const std::string base_url = "http://127.0.0.1:" + std::to_string(port_res.value());
    client::SecureNoteClient cli(base_url, clock, 10000);

    REQUIRE_TRUE(cli.register_account("alice", "AliceSecret_2026!").is_ok());
    auto session_res = cli.login_account("alice", "AliceSecret_2026!");
    REQUIRE_TRUE(session_res.is_ok());
    const auto& alice = session_res.value();

    // Prepare synthetic plaintext file with distinctive marker
    const std::string secret_marker = "CONFIDENTIAL_NOTE_BODY_PLAINTEXT_MARKER_9911";
    const std::filesystem::path src_file = tmp.dir / "secret_report.txt";
    {
        std::ofstream out(src_file, std::ios::binary);
        out << secret_marker;
    }

    auto uploaded = cli.upload_note_file(alice, "AliceSecret_2026!", src_file);
    REQUIRE_TRUE(uploaded.is_ok());
    REQUIRE_EQ(uploaded.value().original_filename, std::string("secret_report.txt"));
    REQUIRE_EQ(uploaded.value().file_size, static_cast<std::int64_t>(secret_marker.size()));

    // Verify zero-knowledge on server disk: blob exists, starts with "NSEC", no plaintext!
    const std::filesystem::path blob_file = tmp.dir / "blobs" / (uploaded.value().note_id + ".bin");
    REQUIRE_TRUE(std::filesystem::exists(blob_file));
    const auto raw_blob = read_all_bytes(blob_file);
    REQUIRE_TRUE(raw_blob.size() > 33);
    REQUIRE_EQ(raw_blob[0], static_cast<std::uint8_t>('N'));
    REQUIRE_EQ(raw_blob[1], static_cast<std::uint8_t>('S'));
    REQUIRE_EQ(raw_blob[2], static_cast<std::uint8_t>('E'));
    REQUIRE_EQ(raw_blob[3], static_cast<std::uint8_t>('C'));
    const std::string raw_blob_str(raw_blob.begin(), raw_blob.end());
    REQUIRE_EQ(raw_blob_str.find(secret_marker), std::string::npos);

    // List notes
    auto list_res = cli.api().list_notes(alice.access_token);
    REQUIRE_TRUE(list_res.is_ok());
    REQUIRE_EQ(list_res.value().size(), std::size_t{1});
    REQUIRE_EQ(list_res.value()[0].note_id, uploaded.value().note_id);

    // Simulate logging in fresh from another device and downloading + decrypting
    auto fresh_session = cli.login_account("alice", "AliceSecret_2026!");
    REQUIRE_TRUE(fresh_session.is_ok());
    const std::filesystem::path out_file = tmp.dir / "decrypted_report.txt";
    auto dl_res = cli.download_note_to_file(
        fresh_session.value(), "AliceSecret_2026!", uploaded.value().note_id, out_file);
    REQUIRE_TRUE(dl_res.is_ok());

    const auto restored = read_all_bytes(out_file);
    REQUIRE_EQ(std::string(restored.begin(), restored.end()), secret_marker);

    srv_res.value()->stop();
}

TEST_CASE(e2e_wrong_password_cannot_unwrap_note_and_leaves_no_corrupt_output_file) {
    TempDirGuard tmp("wrong_pw");
    auto clock = std::make_shared<ManualClock>(1765001000);
    auto srv_res = server::AppServer::create(make_test_config(tmp.dir), clock);
    REQUIRE_TRUE(srv_res.is_ok());
    const int port = srv_res.value()->start_background_ephemeral().value();

    client::SecureNoteClient cli("http://127.0.0.1:" + std::to_string(port), clock, 10000);
    REQUIRE_TRUE(cli.register_account("alice", "GoodPassword_2026!").is_ok());
    auto alice = cli.login_account("alice", "GoodPassword_2026!").value();

    const std::vector<std::uint8_t> payload = {0x01, 0x02, 0x03, 0x04, 0xFF, 0x00, 0xAB};
    auto uploaded = cli.upload_note_bytes(alice, "GoodPassword_2026!", "bin.dat", payload);
    REQUIRE_TRUE(uploaded.is_ok());

    const std::filesystem::path bad_out = tmp.dir / "should_not_exist.dat";
    auto bad_dl =
        cli.download_note_to_file(alice, "WrongPassword_2026!", uploaded.value().note_id, bad_out);
    REQUIRE_FALSE(bad_dl.is_ok());
    REQUIRE_EQ(bad_dl.error().code, common::ErrorCode::CryptoError);
    REQUIRE_FALSE(std::filesystem::exists(bad_out));

    srv_res.value()->stop();
}

TEST_CASE(e2e_cross_user_note_download_and_delete_are_forbidden) {
    TempDirGuard tmp("cross_user");
    auto clock = std::make_shared<ManualClock>(1765002000);
    auto srv_res = server::AppServer::create(make_test_config(tmp.dir), clock);
    REQUIRE_TRUE(srv_res.is_ok());
    const int port = srv_res.value()->start_background_ephemeral().value();

    client::SecureNoteClient cli("http://127.0.0.1:" + std::to_string(port), clock, 10000);
    REQUIRE_TRUE(cli.register_account("alice", "AlicePass_2026!").is_ok());
    REQUIRE_TRUE(cli.register_account("bob", "BobPass_2026!").is_ok());

    auto alice = cli.login_account("alice", "AlicePass_2026!").value();
    auto bob = cli.login_account("bob", "BobPass_2026!").value();

    const std::vector<std::uint8_t> pt = {'p', 'r', 'i', 'v', 'a', 't', 'e'};
    auto uploaded = cli.upload_note_bytes(alice, "AlicePass_2026!", "private.txt", pt).value();

    // Bob's list must be empty
    auto bob_list = cli.api().list_notes(bob.access_token);
    REQUIRE_TRUE(bob_list.is_ok());
    REQUIRE_EQ(bob_list.value().size(), std::size_t{0});

    // Bob cannot download Alice's note
    auto bob_dl = cli.api().download_note(bob.access_token, uploaded.note_id);
    REQUIRE_FALSE(bob_dl.is_ok());
    REQUIRE_EQ(bob_dl.error().code, common::ErrorCode::Forbidden);

    // Bob cannot delete Alice's note
    auto bob_del = cli.api().delete_note(bob.access_token, uploaded.note_id);
    REQUIRE_FALSE(bob_del.is_ok());
    REQUIRE_EQ(bob_del.error().code, common::ErrorCode::Forbidden);

    srv_res.value()->stop();
}

TEST_CASE(e2e_ephemeral_dh_share_between_alice_and_bob_decrypts_exact_bytes) {
    TempDirGuard tmp("dh_share");
    auto clock = std::make_shared<ManualClock>(1765003000);
    auto srv_res = server::AppServer::create(make_test_config(tmp.dir), clock);
    REQUIRE_TRUE(srv_res.is_ok());
    const int port = srv_res.value()->start_background_ephemeral().value();

    const std::string base_url = "http://127.0.0.1:" + std::to_string(port);
    client::SecureNoteClient alice_cli(base_url, clock, 10000);
    client::SecureNoteClient bob_cli(base_url, clock, 10000);

    REQUIRE_TRUE(alice_cli.register_account("alice", "AlicePass_2026!").is_ok());
    REQUIRE_TRUE(bob_cli.register_account("bob", "BobPass_2026!").is_ok());

    auto alice = alice_cli.login_account("alice", "AlicePass_2026!").value();
    // Arbitrary binary fixture
    std::vector<std::uint8_t> binary_note;
    for (int i = 0; i < 512; ++i) {
        binary_note.push_back(static_cast<std::uint8_t>((i * 37) & 0xFF));
    }

    auto uploaded =
        alice_cli.upload_note_bytes(alice, "AlicePass_2026!", "diagram.bin", binary_note).value();

    // Alice shares with Bob (Bob is offline at this moment!)
    auto share_res =
        alice_cli.share_note(alice, "AlicePass_2026!", uploaded.note_id, "bob", 600);
    REQUIRE_TRUE(share_res.is_ok());
    REQUIRE_EQ(share_res.value().summary.recipient_username, std::string("bob"));
    REQUIRE_EQ(share_res.value().summary.status, std::string("active"));

    // Alice logs out (completely offline)
    REQUIRE_TRUE(alice_cli.api().logout(alice.access_token).is_ok());

    // Bob logs in later and opens the temporary share URL
    auto bob = bob_cli.login_account("bob", "BobPass_2026!").value();
    const std::filesystem::path bob_out = tmp.dir / "bob_received.bin";
    auto opened = bob_cli.open_shared_note_to_file(
        bob, "BobPass_2026!", share_res.value().share_url, bob_out);
    REQUIRE_TRUE(opened.is_ok());
    REQUIRE_EQ(opened.value().original_filename, std::string("diagram.bin"));
    REQUIRE_EQ(read_all_bytes(bob_out), binary_note);

    srv_res.value()->stop();
}

TEST_CASE(e2e_wrong_recipient_is_rejected_with_forbidden) {
    TempDirGuard tmp("wrong_recip");
    auto clock = std::make_shared<ManualClock>(1765004000);
    auto srv_res = server::AppServer::create(make_test_config(tmp.dir), clock);
    REQUIRE_TRUE(srv_res.is_ok());
    const int port = srv_res.value()->start_background_ephemeral().value();

    client::SecureNoteClient cli("http://127.0.0.1:" + std::to_string(port), clock, 10000);
    REQUIRE_TRUE(cli.register_account("alice", "AlicePass_2026!").is_ok());
    REQUIRE_TRUE(cli.register_account("bob", "BobPass_2026!").is_ok());
    REQUIRE_TRUE(cli.register_account("charlie", "CharliePass_2026!").is_ok());

    auto alice = cli.login_account("alice", "AlicePass_2026!").value();
    auto charlie = cli.login_account("charlie", "CharliePass_2026!").value();

    const std::vector<std::uint8_t> pt = {'f', 'o', 'r', '_', 'b', 'o', 'b'};
    auto uploaded = cli.upload_note_bytes(alice, "AlicePass_2026!", "for_bob.txt", pt).value();
    auto shared = cli.share_note(alice, "AlicePass_2026!", uploaded.note_id, "bob", 300).value();

    // Charlie tries to open Bob's link -> 403 FORBIDDEN
    auto charlie_open = cli.open_shared_note_bytes(charlie, "CharliePass_2026!", shared.share_url);
    REQUIRE_FALSE(charlie_open.is_ok());
    REQUIRE_EQ(charlie_open.error().code, common::ErrorCode::Forbidden);

    // Charlie also cannot revoke Alice's link -> 403 FORBIDDEN
    auto charlie_rev = cli.api().revoke_share(charlie.access_token, shared.summary.share_id);
    REQUIRE_FALSE(charlie_rev.is_ok());
    REQUIRE_EQ(charlie_rev.error().code, common::ErrorCode::Forbidden);

    srv_res.value()->stop();
}

TEST_CASE(e2e_expired_share_is_rejected_at_boundary) {
    TempDirGuard tmp("expiry");
    auto clock = std::make_shared<ManualClock>(1765005000);
    auto srv_res = server::AppServer::create(make_test_config(tmp.dir), clock);
    REQUIRE_TRUE(srv_res.is_ok());
    const int port = srv_res.value()->start_background_ephemeral().value();

    client::SecureNoteClient cli("http://127.0.0.1:" + std::to_string(port), clock, 10000);
    REQUIRE_TRUE(cli.register_account("alice", "AlicePass_2026!").is_ok());
    REQUIRE_TRUE(cli.register_account("bob", "BobPass_2026!").is_ok());

    auto alice = cli.login_account("alice", "AlicePass_2026!").value();
    auto bob = cli.login_account("bob", "BobPass_2026!").value();

    const std::vector<std::uint8_t> pt = {'t', 'i', 'm', 'e', 'd'};
    auto uploaded = cli.upload_note_bytes(alice, "AlicePass_2026!", "timed.txt", pt).value();
    auto shared = cli.share_note(alice, "AlicePass_2026!", uploaded.note_id, "bob", 120).value();

    // At expires_at - 1: still valid
    clock->set(shared.summary.expires_at - 1);
    auto ok_res = cli.open_shared_note_bytes(bob, "BobPass_2026!", shared.share_url);
    REQUIRE_TRUE(ok_res.is_ok());
    REQUIRE_EQ(ok_res.value().plaintext, pt);

    // At exact boundary now == expires_at: rejected with LINK_EXPIRED (HTTP 410)
    clock->set(shared.summary.expires_at);
    auto exp_res = cli.open_shared_note_bytes(bob, "BobPass_2026!", shared.share_url);
    REQUIRE_FALSE(exp_res.is_ok());
    REQUIRE_EQ(exp_res.error().code, common::ErrorCode::LinkExpired);

    // Shares list reflects "expired" status
    auto shares = cli.api().list_shares(alice.access_token);
    REQUIRE_TRUE(shares.is_ok());
    REQUIRE_EQ(shares.value().size(), std::size_t{1});
    REQUIRE_EQ(shares.value()[0].status, std::string("expired"));

    srv_res.value()->stop();
}

TEST_CASE(e2e_revoked_share_and_deleted_note_reject_subsequent_access) {
    TempDirGuard tmp("revoke_delete");
    auto clock = std::make_shared<ManualClock>(1765006000);
    auto srv_res = server::AppServer::create(make_test_config(tmp.dir), clock);
    REQUIRE_TRUE(srv_res.is_ok());
    const int port = srv_res.value()->start_background_ephemeral().value();

    client::SecureNoteClient cli("http://127.0.0.1:" + std::to_string(port), clock, 10000);
    REQUIRE_TRUE(cli.register_account("alice", "AlicePass_2026!").is_ok());
    REQUIRE_TRUE(cli.register_account("bob", "BobPass_2026!").is_ok());

    auto alice = cli.login_account("alice", "AlicePass_2026!").value();
    auto bob = cli.login_account("bob", "BobPass_2026!").value();

    const std::vector<std::uint8_t> pt = {'r', 'e', 'v', 'o', 'k', 'e'};
    auto uploaded = cli.upload_note_bytes(alice, "AlicePass_2026!", "rev.txt", pt).value();
    auto share1 = cli.share_note(alice, "AlicePass_2026!", uploaded.note_id, "bob", 600).value();
    auto share2 = cli.share_note(alice, "AlicePass_2026!", uploaded.note_id, "bob", 600).value();

    // Revoke share1
    REQUIRE_TRUE(cli.api().revoke_share(alice.access_token, share1.summary.share_id).is_ok());
    auto open_revoked = cli.open_shared_note_bytes(bob, "BobPass_2026!", share1.share_url);
    REQUIRE_FALSE(open_revoked.is_ok());
    REQUIRE_EQ(open_revoked.error().code, common::ErrorCode::LinkExpired);

    // share2 is still active before note deletion
    REQUIRE_TRUE(cli.open_shared_note_bytes(bob, "BobPass_2026!", share2.share_url).is_ok());

    // Delete the underlying note -> deletes blob file and cascades share2
    const std::filesystem::path blob_file = tmp.dir / "blobs" / (uploaded.note_id + ".bin");
    REQUIRE_TRUE(std::filesystem::exists(blob_file));
    REQUIRE_TRUE(cli.api().delete_note(alice.access_token, uploaded.note_id).is_ok());
    REQUIRE_FALSE(std::filesystem::exists(blob_file));

    auto open_after_del = cli.open_shared_note_bytes(bob, "BobPass_2026!", share2.share_url);
    REQUIRE_FALSE(open_after_del.is_ok());
    REQUIRE_EQ(open_after_del.error().code, common::ErrorCode::NotFound);

    srv_res.value()->stop();
}

TEST_CASE(e2e_server_restart_preserves_notes_shares_expiry_and_revocation) {
    TempDirGuard tmp("restart_persist");
    auto clock = std::make_shared<ManualClock>(1765007000);
    const auto cfg = make_test_config(tmp.dir);

    std::string note_id;
    std::string active_share_id;
    std::string revoked_share_id;
    const std::vector<std::uint8_t> pt = {'p', 'e', 'r', 's', 'i', 's', 't', '_', 'o', 'k'};

    // Phase 1: create users, upload note, create two shares, revoke one
    {
        auto srv_res = server::AppServer::create(cfg, clock);
        REQUIRE_TRUE(srv_res.is_ok());
        auto srv = std::move(srv_res.value());
        const int port = srv->start_background_ephemeral().value();
        client::SecureNoteClient cli("http://127.0.0.1:" + std::to_string(port), clock, 10000);

        REQUIRE_TRUE(cli.register_account("alice", "AlicePass_2026!").is_ok());
        REQUIRE_TRUE(cli.register_account("bob", "BobPass_2026!").is_ok());
        auto alice = cli.login_account("alice", "AlicePass_2026!").value();

        note_id = cli.upload_note_bytes(alice, "AlicePass_2026!", "persist.txt", pt).value().note_id;
        active_share_id =
            cli.share_note(alice, "AlicePass_2026!", note_id, "bob", 600).value().summary.share_id;
        revoked_share_id =
            cli.share_note(alice, "AlicePass_2026!", note_id, "bob", 600).value().summary.share_id;
        REQUIRE_TRUE(cli.api().revoke_share(alice.access_token, revoked_share_id).is_ok());

        srv->stop();
    }

    // Phase 2: restart server against the same SQLite DB and blobs/ directory
    {
        auto srv_res = server::AppServer::create(cfg, clock);
        REQUIRE_TRUE(srv_res.is_ok());
        auto srv = std::move(srv_res.value());
        const int port = srv->start_background_ephemeral().value();
        client::SecureNoteClient cli("http://127.0.0.1:" + std::to_string(port), clock, 10000);

        auto bob = cli.login_account("bob", "BobPass_2026!").value();

        // Revoked link remains rejected after restart
        auto rev_open = cli.open_shared_note_bytes(bob, "BobPass_2026!", revoked_share_id);
        REQUIRE_FALSE(rev_open.is_ok());
        REQUIRE_EQ(rev_open.error().code, common::ErrorCode::LinkExpired);

        // Active link still decrypts cleanly before expiry
        auto ok_open = cli.open_shared_note_bytes(bob, "BobPass_2026!", active_share_id);
        REQUIRE_TRUE(ok_open.is_ok());
        REQUIRE_EQ(ok_open.value().plaintext, pt);

        // Advance clock past expiry -> rejected after restart too
        clock->advance(601);
        auto exp_open = cli.open_shared_note_bytes(bob, "BobPass_2026!", active_share_id);
        REQUIRE_FALSE(exp_open.is_ok());
        REQUIRE_EQ(exp_open.error().code, common::ErrorCode::LinkExpired);

        srv->stop();
    }
}

int main() {
    return noteshare::testing::run_all_tests("e2e_integration_tests");
}
