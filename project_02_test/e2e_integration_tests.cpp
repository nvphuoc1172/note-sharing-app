#include <atomic>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include <httplib/httplib.h>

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

TEST_CASE(e2e_share_verifies_recipient_fingerprint_and_blocks_key_substitution) {
    TempDirGuard tmp("fp_verify");
    auto clock = std::make_shared<ManualClock>(1765008000);
    auto srv_res = server::AppServer::create(make_test_config(tmp.dir), clock);
    REQUIRE_TRUE(srv_res.is_ok());
    const int port = srv_res.value()->start_background_ephemeral().value();

    client::SecureNoteClient cli("http://127.0.0.1:" + std::to_string(port), clock, 10000);
    REQUIRE_TRUE(cli.register_account("alice", "AlicePass_2026!").is_ok());
    REQUIRE_TRUE(cli.register_account("bob", "BobPass_2026!").is_ok());
    REQUIRE_TRUE(cli.register_account("charlie", "CharliePass_2026!").is_ok());

    auto alice = cli.login_account("alice", "AlicePass_2026!").value();
    auto bob = cli.login_account("bob", "BobPass_2026!").value();
    auto charlie = cli.login_account("charlie", "CharliePass_2026!").value();

    const std::string bob_fp =
        crypto::KeyManager::public_key_fingerprint(bob.key_bundle.dh_public_key).value();
    const std::string charlie_fp =
        crypto::KeyManager::public_key_fingerprint(charlie.key_bundle.dh_public_key).value();
    REQUIRE_NE(bob_fp, charlie_fp);

    const std::vector<std::uint8_t> pt = {'v', 'e', 'r', 'i', 'f', 'i', 'e', 'd'};
    auto uploaded = cli.upload_note_bytes(alice, "AlicePass_2026!", "verified.txt", pt).value();

    // Sharing with a mismatched expected fingerprint (e.g., server swapped public key) MUST fail
    // before any share record is created on the server.
    auto bad_share = cli.share_note(
        alice, "AlicePass_2026!", uploaded.note_id, "bob", 300, std::nullopt, charlie_fp);
    REQUIRE_FALSE(bad_share.is_ok());
    REQUIRE_EQ(bad_share.error().code, common::ErrorCode::CryptoError);
    REQUIRE_EQ(cli.api().list_shares(alice.access_token).value().size(), std::size_t{0});

    // Sharing with Bob's authentic out-of-band fingerprint succeeds and Bob decrypts exact bytes.
    auto ok_share = cli.share_note(
        alice, "AlicePass_2026!", uploaded.note_id, "bob", 300, std::nullopt, bob_fp);
    REQUIRE_TRUE(ok_share.is_ok());
    REQUIRE_EQ(ok_share.value().recipient_fingerprint, bob_fp);

    auto opened = cli.open_shared_note_bytes(bob, "BobPass_2026!", ok_share.value().share_url);
    REQUIRE_TRUE(opened.is_ok());
    REQUIRE_EQ(opened.value().plaintext, pt);

    srv_res.value()->stop();
}

TEST_CASE(e2e_share_max_uses_enforces_one_time_and_counted_access) {
    TempDirGuard tmp("max_uses");
    auto clock = std::make_shared<ManualClock>(1765009000);
    const auto cfg = make_test_config(tmp.dir);
    std::string one_time_id;
    std::string two_use_id;
    const std::vector<std::uint8_t> pt = {'o', 'n', 'e', '_', 't', 'i', 'm', 'e'};

    {
        auto srv_res = server::AppServer::create(cfg, clock);
        REQUIRE_TRUE(srv_res.is_ok());
        auto srv = std::move(srv_res.value());
        const int port = srv->start_background_ephemeral().value();

        client::SecureNoteClient cli("http://127.0.0.1:" + std::to_string(port), clock, 10000);
        REQUIRE_TRUE(cli.register_account("alice", "AlicePass_2026!").is_ok());
        REQUIRE_TRUE(cli.register_account("bob", "BobPass_2026!").is_ok());

        auto alice = cli.login_account("alice", "AlicePass_2026!").value();
        auto bob = cli.login_account("bob", "BobPass_2026!").value();
        auto uploaded = cli.upload_note_bytes(alice, "AlicePass_2026!", "once.txt", pt).value();

        // Non-positive max_uses is rejected
        auto bad_limit = cli.share_note(alice, "AlicePass_2026!", uploaded.note_id, "bob", 600, 0);
        REQUIRE_FALSE(bad_limit.is_ok());
        REQUIRE_EQ(bad_limit.error().code, common::ErrorCode::InvalidInput);

        // One-time share (max_uses = 1)
        auto s1 = cli.share_note(alice, "AlicePass_2026!", uploaded.note_id, "bob", 600, 1);
        REQUIRE_TRUE(s1.is_ok());
        REQUIRE_TRUE(s1.value().summary.max_uses.has_value());
        REQUIRE_EQ(*s1.value().summary.max_uses, std::int64_t{1});
        REQUIRE_EQ(s1.value().summary.access_count, std::int64_t{0});
        one_time_id = s1.value().summary.share_id;

        // First open succeeds; second open fails with LINK_EXPIRED (HTTP 410)
        auto open1 = cli.open_shared_note_bytes(bob, "BobPass_2026!", s1.value().share_url);
        REQUIRE_TRUE(open1.is_ok());
        REQUIRE_EQ(open1.value().plaintext, pt);

        auto open2 = cli.open_shared_note_bytes(bob, "BobPass_2026!", s1.value().share_url);
        REQUIRE_FALSE(open2.is_ok());
        REQUIRE_EQ(open2.error().code, common::ErrorCode::LinkExpired);

        // Two-use share (max_uses = 2)
        auto s2 = cli.share_note(alice, "AlicePass_2026!", uploaded.note_id, "bob", 600, 2);
        REQUIRE_TRUE(s2.is_ok());
        two_use_id = s2.value().summary.share_id;
        REQUIRE_TRUE(cli.open_shared_note_bytes(bob, "BobPass_2026!", s2.value().share_url).is_ok());
        REQUIRE_TRUE(cli.open_shared_note_bytes(bob, "BobPass_2026!", s2.value().share_url).is_ok());
        auto open3 = cli.open_shared_note_bytes(bob, "BobPass_2026!", s2.value().share_url);
        REQUIRE_FALSE(open3.is_ok());
        REQUIRE_EQ(open3.error().code, common::ErrorCode::LinkExpired);

        // Status in list_shares reflects "exhausted" and exact counts
        auto listed = cli.api().list_shares(alice.access_token).value();
        REQUIRE_EQ(listed.size(), std::size_t{2});
        for (const auto& item : listed) {
            REQUIRE_EQ(item.status, std::string("exhausted"));
            if (item.share_id == one_time_id) {
                REQUIRE_EQ(item.access_count, std::int64_t{1});
            } else {
                REQUIRE_EQ(item.access_count, std::int64_t{2});
            }
        }

        srv->stop();
    }

    // Verify exhausted state survives server restart
    {
        auto srv_res = server::AppServer::create(cfg, clock);
        REQUIRE_TRUE(srv_res.is_ok());
        auto srv = std::move(srv_res.value());
        const int port = srv->start_background_ephemeral().value();

        client::SecureNoteClient cli("http://127.0.0.1:" + std::to_string(port), clock, 10000);
        auto bob = cli.login_account("bob", "BobPass_2026!").value();
        auto retry = cli.open_shared_note_bytes(bob, "BobPass_2026!", one_time_id);
        REQUIRE_FALSE(retry.is_ok());
        REQUIRE_EQ(retry.error().code, common::ErrorCode::LinkExpired);

        auto retry2 = cli.open_shared_note_bytes(bob, "BobPass_2026!", two_use_id);
        REQUIRE_FALSE(retry2.is_ok());
        REQUIRE_EQ(retry2.error().code, common::ErrorCode::LinkExpired);

        srv->stop();
    }
}

TEST_CASE(e2e_concurrent_share_access_never_exceeds_max_uses) {
    TempDirGuard tmp("max_uses_concurrent");
    auto clock = std::make_shared<ManualClock>(1765009500);
    auto srv_res = server::AppServer::create(make_test_config(tmp.dir), clock);
    REQUIRE_TRUE(srv_res.is_ok());
    const int port = srv_res.value()->start_background_ephemeral().value();

    client::SecureNoteClient cli("http://127.0.0.1:" + std::to_string(port), clock, 10000);
    REQUIRE_TRUE(cli.register_account("alice", "AlicePass_2026!").is_ok());
    REQUIRE_TRUE(cli.register_account("bob", "BobPass_2026!").is_ok());

    auto alice = cli.login_account("alice", "AlicePass_2026!").value();
    auto bob = cli.login_account("bob", "BobPass_2026!").value();
    const std::vector<std::uint8_t> plaintext = {'c', 'o', 'n', 'c', 'u', 'r', 'r', 'e', 'n', 't'};
    auto uploaded = cli.upload_note_bytes(alice, "AlicePass_2026!", "concurrent.txt", plaintext);
    REQUIRE_TRUE(uploaded.is_ok());
    auto share = cli.share_note(
        alice, "AlicePass_2026!", uploaded.value().note_id, "bob", 600, 3);
    REQUIRE_TRUE(share.is_ok());

    constexpr int kWorkers = 12;
    std::atomic<int> ready{0};
    std::atomic<bool> start{false};
    std::atomic<int> successes{0};
    std::atomic<int> expired{0};
    std::atomic<int> unexpected_errors{0};
    std::vector<std::thread> workers;
    workers.reserve(kWorkers);

    for (int i = 0; i < kWorkers; ++i) {
        workers.emplace_back([&, bob_session = bob, share_url = share.value().share_url]() {
            ready.fetch_add(1, std::memory_order_release);
            while (!start.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }

            client::SecureNoteClient worker_cli(
                "http://127.0.0.1:" + std::to_string(port), clock, 10000);
            auto opened = worker_cli.open_shared_note_bytes(
                bob_session, "BobPass_2026!", share_url);
            if (opened) {
                if (opened.value().plaintext == plaintext) {
                    successes.fetch_add(1, std::memory_order_relaxed);
                } else {
                    unexpected_errors.fetch_add(1, std::memory_order_relaxed);
                }
            } else if (opened.error().code == common::ErrorCode::LinkExpired) {
                expired.fetch_add(1, std::memory_order_relaxed);
            } else {
                unexpected_errors.fetch_add(1, std::memory_order_relaxed);
            }
        });
    }

    while (ready.load(std::memory_order_acquire) != kWorkers) {
        std::this_thread::yield();
    }
    start.store(true, std::memory_order_release);
    for (auto& worker : workers) {
        worker.join();
    }

    REQUIRE_EQ(successes.load(), 3);
    REQUIRE_EQ(expired.load(), kWorkers - 3);
    REQUIRE_EQ(unexpected_errors.load(), 0);
    auto listed = cli.api().list_shares(alice.access_token);
    REQUIRE_TRUE(listed.is_ok());
    REQUIRE_EQ(listed.value().size(), std::size_t{1});
    REQUIRE_EQ(listed.value()[0].access_count, std::int64_t{3});
    REQUIRE_EQ(listed.value()[0].status, std::string("exhausted"));

    srv_res.value()->stop();
}

TEST_CASE(e2e_purge_expired_shares_removes_only_inactive_links_of_owner) {
    TempDirGuard tmp("purge_shares");
    auto clock = std::make_shared<ManualClock>(1765010000);
    auto srv_res = server::AppServer::create(make_test_config(tmp.dir), clock);
    REQUIRE_TRUE(srv_res.is_ok());
    const int port = srv_res.value()->start_background_ephemeral().value();

    client::SecureNoteClient cli("http://127.0.0.1:" + std::to_string(port), clock, 10000);
    REQUIRE_TRUE(cli.register_account("alice", "AlicePass_2026!").is_ok());
    REQUIRE_TRUE(cli.register_account("bob", "BobPass_2026!").is_ok());

    auto alice = cli.login_account("alice", "AlicePass_2026!").value();
    auto bob = cli.login_account("bob", "BobPass_2026!").value();

    const std::vector<std::uint8_t> pt_a = {'a', 'l', 'i', 'c', 'e'};
    const std::vector<std::uint8_t> pt_b = {'b', 'o', 'b'};
    auto note_a = cli.upload_note_bytes(alice, "AlicePass_2026!", "a.txt", pt_a).value();
    auto note_b = cli.upload_note_bytes(bob, "BobPass_2026!", "b.txt", pt_b).value();

    // Alice creates 4 shares: active (600s), short-lived (60s), revoked (600s), exhausted (max_uses=1)
    auto s_active = cli.share_note(alice, "AlicePass_2026!", note_a.note_id, "bob", 600).value();
    auto s_expired = cli.share_note(alice, "AlicePass_2026!", note_a.note_id, "bob", 60).value();
    auto s_revoked = cli.share_note(alice, "AlicePass_2026!", note_a.note_id, "bob", 600).value();
    auto s_exhausted =
        cli.share_note(alice, "AlicePass_2026!", note_a.note_id, "bob", 600, 1).value();

    // Bob creates 1 short-lived share for Alice (must remain untouched by Alice's purge)
    auto s_bob_expired = cli.share_note(bob, "BobPass_2026!", note_b.note_id, "alice", 60).value();

    REQUIRE_TRUE(cli.api().revoke_share(alice.access_token, s_revoked.summary.share_id).is_ok());
    REQUIRE_TRUE(cli.open_shared_note_bytes(bob, "BobPass_2026!", s_exhausted.share_url).is_ok());

    // Advance 61s so the two 60s links expire while 600s active link remains valid
    clock->advance(61);

    auto purged_a = cli.api().purge_expired_shares(alice.access_token);
    REQUIRE_TRUE(purged_a.is_ok());
    REQUIRE_EQ(purged_a.value(), std::int64_t{3});

    // Only Alice's active share remains and still decrypts cleanly
    auto alice_shares = cli.api().list_shares(alice.access_token).value();
    REQUIRE_EQ(alice_shares.size(), std::size_t{1});
    REQUIRE_EQ(alice_shares[0].share_id, s_active.summary.share_id);
    REQUIRE_EQ(alice_shares[0].status, std::string("active"));

    auto still_ok = cli.open_shared_note_bytes(bob, "BobPass_2026!", s_active.share_url);
    REQUIRE_TRUE(still_ok.is_ok());
    REQUIRE_EQ(still_ok.value().plaintext, pt_a);

    // Purged expired share is now removed (NotFound)
    auto gone = cli.open_shared_note_bytes(bob, "BobPass_2026!", s_expired.share_url);
    REQUIRE_FALSE(gone.is_ok());
    REQUIRE_EQ(gone.error().code, common::ErrorCode::NotFound);

    // Bob's expired share was untouched by Alice, and Bob can purge it himself
    auto bob_shares_before = cli.api().list_shares(bob.access_token).value();
    REQUIRE_EQ(bob_shares_before.size(), std::size_t{1});
    REQUIRE_EQ(bob_shares_before[0].share_id, s_bob_expired.summary.share_id);

    auto purged_b = cli.api().purge_expired_shares(bob.access_token);
    REQUIRE_TRUE(purged_b.is_ok());
    REQUIRE_EQ(purged_b.value(), std::int64_t{1});
    REQUIRE_EQ(cli.api().list_shares(bob.access_token).value().size(), std::size_t{0});

    srv_res.value()->stop();
}

TEST_CASE(e2e_share_audit_log_records_granted_and_denied_attempts_for_owner_only) {
    TempDirGuard tmp("audit_logs");
    auto clock = std::make_shared<ManualClock>(1765011000);
    auto srv_res = server::AppServer::create(make_test_config(tmp.dir), clock);
    REQUIRE_TRUE(srv_res.is_ok());
    const int port = srv_res.value()->start_background_ephemeral().value();

    client::SecureNoteClient cli("http://127.0.0.1:" + std::to_string(port), clock, 10000);
    REQUIRE_TRUE(cli.register_account("alice", "AlicePass_2026!").is_ok());
    REQUIRE_TRUE(cli.register_account("bob", "BobPass_2026!").is_ok());
    REQUIRE_TRUE(cli.register_account("charlie", "CharliePass_2026!").is_ok());

    auto alice = cli.login_account("alice", "AlicePass_2026!").value();
    auto bob = cli.login_account("bob", "BobPass_2026!").value();
    auto charlie = cli.login_account("charlie", "CharliePass_2026!").value();

    const std::vector<std::uint8_t> pt = {'a', 'u', 'd', 'i', 't', '_', 'm', 'e'};
    auto note = cli.upload_note_bytes(alice, "AlicePass_2026!", "audit.txt", pt).value();
    auto share = cli.share_note(alice, "AlicePass_2026!", note.note_id, "bob", 600, 1).value();

    // Initially no logs
    auto empty_logs = cli.api().list_share_logs(alice.access_token, share.summary.share_id);
    REQUIRE_TRUE(empty_logs.is_ok());
    REQUIRE_EQ(empty_logs.value().size(), std::size_t{0});

    // 1. Unauthorized user Charlie tries to open -> denied_forbidden
    clock->advance(5);
    auto charlie_open = cli.open_shared_note_bytes(charlie, "CharliePass_2026!", share.share_url);
    REQUIRE_FALSE(charlie_open.is_ok());
    REQUIRE_EQ(charlie_open.error().code, common::ErrorCode::Forbidden);

    // 2. Designated recipient Bob opens once -> granted
    clock->advance(5);
    auto bob_open1 = cli.open_shared_note_bytes(bob, "BobPass_2026!", share.share_url);
    REQUIRE_TRUE(bob_open1.is_ok());
    REQUIRE_EQ(bob_open1.value().plaintext, pt);

    // 3. Bob tries to open a second time -> denied_exhausted
    clock->advance(5);
    auto bob_open2 = cli.open_shared_note_bytes(bob, "BobPass_2026!", share.share_url);
    REQUIRE_FALSE(bob_open2.is_ok());
    REQUIRE_EQ(bob_open2.error().code, common::ErrorCode::LinkExpired);

    // Non-owner Bob cannot view the share's audit logs
    auto bob_logs = cli.api().list_share_logs(bob.access_token, share.summary.share_id);
    REQUIRE_FALSE(bob_logs.is_ok());
    REQUIRE_EQ(bob_logs.error().code, common::ErrorCode::Forbidden);

    // Owner Alice inspects all 3 audit log entries in reverse chronological order
    auto alice_logs = cli.api().list_share_logs(alice.access_token, share.summary.share_id);
    REQUIRE_TRUE(alice_logs.is_ok());
    REQUIRE_EQ(alice_logs.value().size(), std::size_t{3});

    REQUIRE_EQ(alice_logs.value()[0].accessor_username, std::string("bob"));
    REQUIRE_EQ(alice_logs.value()[0].outcome, std::string("denied_exhausted"));
    REQUIRE_EQ(alice_logs.value()[1].accessor_username, std::string("bob"));
    REQUIRE_EQ(alice_logs.value()[1].outcome, std::string("granted"));
    REQUIRE_EQ(alice_logs.value()[2].accessor_username, std::string("charlie"));
    REQUIRE_EQ(alice_logs.value()[2].outcome, std::string("denied_forbidden"));

    srv_res.value()->stop();
}

TEST_CASE(e2e_self_destructing_note_ttl_automatically_purges_sql_and_disk_blob) {
    TempDirGuard tmp("auto_purge_ttl");
    auto clock = std::make_shared<ManualClock>(1765020000);
    auto srv_res = server::AppServer::create(make_test_config(tmp.dir), clock);
    REQUIRE_TRUE(srv_res.is_ok());
    const int port = srv_res.value()->start_background_ephemeral().value();

    client::SecureNoteClient cli("http://127.0.0.1:" + std::to_string(port), clock, 10000);
    REQUIRE_TRUE(cli.register_account("alice", "AlicePass_2026!").is_ok());
    REQUIRE_TRUE(cli.register_account("bob", "BobPass_2026!").is_ok());

    auto alice = cli.login_account("alice", "AlicePass_2026!").value();
    auto bob = cli.login_account("bob", "BobPass_2026!").value();

    const std::vector<std::uint8_t> pt = {'e', 'p', 'h', 'e', 'm', 'e', 'r', 'a', 'l'};
    auto uploaded = cli.upload_note_bytes(alice, "AlicePass_2026!", "temp.txt", pt, 60);
    REQUIRE_TRUE(uploaded.is_ok());
    REQUIRE_TRUE(uploaded.value().expires_at.has_value());

    const std::filesystem::path blob_file =
        tmp.dir / "blobs" / (uploaded.value().note_id + ".bin");
    REQUIRE_TRUE(std::filesystem::exists(blob_file));

    auto shared =
        cli.share_note(alice, "AlicePass_2026!", uploaded.value().note_id, "bob", 300).value();

    clock->advance(59);
    REQUIRE_TRUE(
        cli.download_note_bytes(alice, "AlicePass_2026!", uploaded.value().note_id).is_ok());

    // At TTL boundary (now == note.expires_at): server purges SQLite row AND disk .bin file
    clock->advance(1);
    auto dl_after = cli.download_note_bytes(alice, "AlicePass_2026!", uploaded.value().note_id);
    REQUIRE_FALSE(dl_after.is_ok());
    REQUIRE_EQ(dl_after.error().code, common::ErrorCode::NotFound);
    REQUIRE_FALSE(std::filesystem::exists(blob_file));

    auto share_after = cli.open_shared_note_bytes(bob, "BobPass_2026!", shared.share_url);
    REQUIRE_FALSE(share_after.is_ok());
    REQUIRE_EQ(share_after.error().code, common::ErrorCode::NotFound);

    srv_res.value()->stop();
}

TEST_CASE(e2e_received_shares_lists_incoming_links_for_designated_recipient) {
    TempDirGuard tmp("received_shares");
    auto clock = std::make_shared<ManualClock>(1765025000);
    auto srv_res = server::AppServer::create(make_test_config(tmp.dir), clock);
    REQUIRE_TRUE(srv_res.is_ok());
    const int port = srv_res.value()->start_background_ephemeral().value();

    client::SecureNoteClient cli("http://127.0.0.1:" + std::to_string(port), clock, 10000);
    REQUIRE_TRUE(cli.register_account("alice", "AlicePass_2026!").is_ok());
    REQUIRE_TRUE(cli.register_account("bob", "BobPass_2026!").is_ok());
    REQUIRE_TRUE(cli.register_account("charlie", "CharliePass_2026!").is_ok());

    auto alice = cli.login_account("alice", "AlicePass_2026!").value();
    auto bob = cli.login_account("bob", "BobPass_2026!").value();
    auto charlie = cli.login_account("charlie", "CharliePass_2026!").value();

    const std::vector<std::uint8_t> pt = {'i', 'n', 'b', 'o', 'x'};
    auto note = cli.upload_note_bytes(alice, "AlicePass_2026!", "inbox.txt", pt).value();
    auto shared = cli.share_note(alice, "AlicePass_2026!", note.note_id, "bob", 300, 2).value();

    auto bob_received = cli.api().list_received_shares(bob.access_token);
    REQUIRE_TRUE(bob_received.is_ok());
    REQUIRE_EQ(bob_received.value().size(), std::size_t{1});
    REQUIRE_EQ(bob_received.value()[0].share_id, shared.summary.share_id);
    REQUIRE_EQ(bob_received.value()[0].owner_username, std::string("alice"));
    REQUIRE_EQ(bob_received.value()[0].original_filename, std::string("inbox.txt"));

    auto charlie_received = cli.api().list_received_shares(charlie.access_token);
    REQUIRE_TRUE(charlie_received.is_ok());
    REQUIRE_EQ(charlie_received.value().size(), std::size_t{0});

    srv_res.value()->stop();
}

TEST_CASE(e2e_binary_vs_json_transport_and_key_only_endpoint_interoperate_and_validate_size) {
    TempDirGuard tmp("transport_interop");
    auto clock = std::make_shared<ManualClock>(1765030000);
    auto srv_res = server::AppServer::create(make_test_config(tmp.dir), clock);
    REQUIRE_TRUE(srv_res.is_ok());
    const int port = srv_res.value()->start_background_ephemeral().value();

    client::SecureNoteClient cli("http://127.0.0.1:" + std::to_string(port), clock, 10000);
    REQUIRE_TRUE(cli.register_account("alice", "AlicePass_2026!").is_ok());
    auto alice = cli.login_account("alice", "AlicePass_2026!").value();

    std::vector<std::uint8_t> large_pt(128 * 1024);
    for (std::size_t i = 0; i < large_pt.size(); ++i) {
        large_pt[i] = static_cast<std::uint8_t>((i * 131 + 17) & 0xFF);
    }

    auto up = cli.upload_note_bytes(alice, "AlicePass_2026!", "large.bin", large_pt).value();
    auto dl_bin = cli.api().download_note(alice.access_token, up.note_id);
    auto dl_json = cli.api().download_note_json(alice.access_token, up.note_id);
    REQUIRE_TRUE(dl_bin.is_ok());
    REQUIRE_TRUE(dl_json.is_ok());
    REQUIRE_EQ(dl_bin.value().encrypted_blob, dl_json.value().encrypted_blob);
    REQUIRE_EQ(dl_bin.value().owner_wrapped_key, dl_json.value().owner_wrapped_key);

    auto key_only = cli.api().get_note_key(alice.access_token, up.note_id);
    REQUIRE_TRUE(key_only.is_ok());
    REQUIRE_EQ(key_only.value().owner_wrapped_key, dl_bin.value().owner_wrapped_key);

    // Mismatched declared file_size is rejected by server integrity check
    notes::UploadNoteInput bad_size_input;
    bad_size_input.note_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    bad_size_input.original_filename = "bad.bin";
    bad_size_input.file_size = 999999;
    bad_size_input.owner_wrapped_key = dl_bin.value().owner_wrapped_key;
    bad_size_input.encrypted_blob = dl_bin.value().encrypted_blob;
    auto bad_up = cli.api().upload_note(alice.access_token, bad_size_input);
    REQUIRE_FALSE(bad_up.is_ok());
    REQUIRE_EQ(bad_up.error().code, common::ErrorCode::InvalidInput);

    srv_res.value()->stop();
}

TEST_CASE(e2e_upload_with_existing_note_id_is_rejected_and_preserves_original_blob) {
    TempDirGuard tmp("duplicate_note_id");
    auto clock = std::make_shared<ManualClock>(1765040000);
    auto srv_res = server::AppServer::create(make_test_config(tmp.dir), clock);
    REQUIRE_TRUE(srv_res.is_ok());
    const int port = srv_res.value()->start_background_ephemeral().value();

    client::SecureNoteClient cli("http://127.0.0.1:" + std::to_string(port), clock, 10000);
    REQUIRE_TRUE(cli.register_account("alice", "AlicePass_2026!").is_ok());
    REQUIRE_TRUE(cli.register_account("bob", "BobPass_2026!").is_ok());
    auto alice = cli.login_account("alice", "AlicePass_2026!").value();
    auto bob = cli.login_account("bob", "BobPass_2026!").value();

    const std::vector<std::uint8_t> alice_pt = {'a', 'l', 'i', 'c', 'e'};
    const std::vector<std::uint8_t> bob_pt = {'b', 'o', 'b'};
    auto alice_note = cli.upload_note_bytes(alice, "AlicePass_2026!", "a.txt", alice_pt).value();
    auto bob_note = cli.upload_note_bytes(bob, "BobPass_2026!", "b.txt", bob_pt).value();
    const auto bob_data = cli.api().download_note(bob.access_token, bob_note.note_id).value();

    // A share recipient legitimately learns note_id, so it must not work as a write handle.
    notes::UploadNoteInput hostile;
    hostile.note_id = alice_note.note_id;
    hostile.original_filename = "hostile.txt";
    hostile.file_size = bob_data.summary.file_size;
    hostile.owner_wrapped_key = bob_data.owner_wrapped_key;
    hostile.encrypted_blob = bob_data.encrypted_blob;
    auto dup = cli.api().upload_note(bob.access_token, hostile);
    REQUIRE_FALSE(dup.is_ok());
    REQUIRE_EQ(dup.error().code, common::ErrorCode::AlreadyExists);

    auto still_there = cli.download_note_bytes(alice, "AlicePass_2026!", alice_note.note_id);
    REQUIRE_TRUE(still_there.is_ok());
    REQUIRE_EQ(still_there.value().plaintext, alice_pt);

    // Exactly the two accepted blobs remain: no leftover temporary file.
    std::size_t files = 0;
    for (const auto& entry : std::filesystem::directory_iterator(tmp.dir / "blobs")) {
        REQUIRE_EQ(entry.path().extension().string(), std::string(".bin"));
        ++files;
    }
    REQUIRE_EQ(files, std::size_t{2});

    srv_res.value()->stop();
}

TEST_CASE(e2e_open_share_url_on_foreign_server_never_sends_session_token) {
    TempDirGuard tmp("foreign_share_url");
    auto clock = std::make_shared<ManualClock>(1765050000);
    auto srv_res = server::AppServer::create(make_test_config(tmp.dir), clock);
    REQUIRE_TRUE(srv_res.is_ok());
    const int port = srv_res.value()->start_background_ephemeral().value();
    const std::string port_str = std::to_string(port);

    client::SecureNoteClient cli("http://127.0.0.1:" + port_str, clock, 10000);
    REQUIRE_TRUE(cli.register_account("alice", "AlicePass_2026!").is_ok());
    REQUIRE_TRUE(cli.register_account("bob", "BobPass_2026!").is_ok());
    auto alice = cli.login_account("alice", "AlicePass_2026!").value();
    auto bob = cli.login_account("bob", "BobPass_2026!").value();
    const std::vector<std::uint8_t> pt = {'s', 'h', 'a', 'r', 'e', 'd'};
    auto note = cli.upload_note_bytes(alice, "AlicePass_2026!", "s.txt", pt).value();
    auto share = cli.share_note(alice, "AlicePass_2026!", note.note_id, "bob", 600).value();

    // Rogue server that counts every request and remembers whether a token arrived.
    httplib::Server rogue;
    std::atomic<int> rogue_hits{0};
    std::atomic<int> rogue_tokens{0};
    rogue.Get(".*", [&](const httplib::Request& req, httplib::Response& res) {
        ++rogue_hits;
        if (req.has_header("Authorization")) {
            ++rogue_tokens;
        }
        res.status = 404;
    });
    const int rogue_port = rogue.bind_to_any_port("127.0.0.1");
    std::thread rogue_thread([&] { rogue.listen_after_bind(); });
    rogue.wait_until_ready();

    auto phished = cli.open_shared_note_bytes(
        bob,
        "BobPass_2026!",
        "http://127.0.0.1:" + std::to_string(rogue_port) + share.summary.share_path);
    rogue.stop();
    rogue_thread.join();

    REQUIRE_EQ(rogue_tokens.load(), 0);
    REQUIRE_EQ(rogue_hits.load(), 0);
    REQUIRE_FALSE(phished.is_ok());
    REQUIRE_EQ(phished.error().code, common::ErrorCode::InvalidInput);

    // Userinfo trick: the real host is what follows '@'.
    auto userinfo = cli.open_shared_note_bytes(
        bob,
        "BobPass_2026!",
        "http://127.0.0.1:" + port_str + "@127.0.0.1:1" + share.summary.share_path);
    REQUIRE_FALSE(userinfo.is_ok());
    REQUIRE_EQ(userinfo.error().code, common::ErrorCode::InvalidInput);

    // Same server still works as full URL, differently-cased URL, and bare share_id.
    for (const std::string& target :
         {share.share_url,
          "HTTP://127.0.0.1:" + port_str + share.summary.share_path + "/",
          share.summary.share_id}) {
        auto opened = cli.open_shared_note_bytes(bob, "BobPass_2026!", target);
        REQUIRE_TRUE(opened.is_ok());
        REQUIRE_EQ(opened.value().plaintext, pt);
    }

    srv_res.value()->stop();
}

TEST_CASE(e2e_non_utf8_filename_is_rejected_and_never_breaks_listings) {
    TempDirGuard tmp("utf8_filename");
    auto clock = std::make_shared<ManualClock>(1765060000);
    auto srv_res = server::AppServer::create(make_test_config(tmp.dir), clock);
    REQUIRE_TRUE(srv_res.is_ok());
    const int port = srv_res.value()->start_background_ephemeral().value();

    client::SecureNoteClient cli("http://127.0.0.1:" + std::to_string(port), clock, 10000);
    REQUIRE_TRUE(cli.register_account("alice", "AlicePass_2026!").is_ok());
    REQUIRE_TRUE(cli.register_account("bob", "BobPass_2026!").is_ok());
    auto alice = cli.login_account("alice", "AlicePass_2026!").value();
    auto bob = cli.login_account("bob", "BobPass_2026!").value();
    const std::vector<std::uint8_t> pt = {'x'};

    // "ghi chu.txt" with Vietnamese u-acute: valid as UTF-8, invalid as a CP1252 byte.
    const std::string utf8_name = "ghi ch\xC3\xBA.txt";
    const std::string cp1252_name = "ghi ch\xFA.txt";

    auto good = cli.upload_note_bytes(alice, "AlicePass_2026!", utf8_name, pt);
    REQUIRE_TRUE(good.is_ok());
    REQUIRE_EQ(good.value().original_filename, utf8_name);
    REQUIRE_TRUE(
        cli.share_note(alice, "AlicePass_2026!", good.value().note_id, "bob", 600).is_ok());

    auto bad = cli.upload_note_bytes(alice, "AlicePass_2026!", cp1252_name, pt);
    REQUIRE_FALSE(bad.is_ok());
    REQUIRE_EQ(bad.error().code, common::ErrorCode::InvalidInput);

    auto listed = cli.api().list_notes(alice.access_token);
    REQUIRE_TRUE(listed.is_ok());
    REQUIRE_EQ(listed.value().size(), std::size_t{1});

    // A row stored before this validation existed must not break the owner or the recipient.
    REQUIRE_TRUE(srv_res.value()
                     ->database()
                     ->exec_sql("UPDATE notes SET original_filename = CAST(X'6368FA' AS TEXT);")
                     .is_ok());
    REQUIRE_TRUE(cli.api().list_notes(alice.access_token).is_ok());
    REQUIRE_TRUE(cli.api().list_received_shares(bob.access_token).is_ok());

    srv_res.value()->stop();
}

TEST_CASE(server_refuses_public_dev_secrets_without_opt_in_or_off_loopback) {
    TempDirGuard tmp("dev_secrets");
    auto cfg = make_test_config(tmp.dir);
    cfg.using_dev_fallback_secrets = true;

    auto no_opt_in = server::AppServer::create(cfg);
    REQUIRE_FALSE(no_opt_in.is_ok());
    REQUIRE_EQ(no_opt_in.error().code, common::ErrorCode::InvalidInput);

    cfg.allow_dev_secrets = true;
    cfg.host = "0.0.0.0";
    auto on_lan = server::AppServer::create(cfg);
    REQUIRE_FALSE(on_lan.is_ok());
    REQUIRE_EQ(on_lan.error().code, common::ErrorCode::InvalidInput);

    cfg.host = "127.0.0.1";
    REQUIRE_TRUE(server::AppServer::create(cfg).is_ok());
}

int main() {
    return noteshare::testing::run_all_tests("e2e_integration_tests");
}
