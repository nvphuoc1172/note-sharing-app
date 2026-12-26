#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

#include <httplib/httplib.h>
#include <nlohmann/json.hpp>

#include "noteshare/client/secure_note_client.hpp"
#include "noteshare/common/encoding.hpp"
#include "noteshare/common/protocol.hpp"
#include "noteshare/crypto/key_manager.hpp"
#include "noteshare/crypto/note_crypto.hpp"
#include "noteshare/server/app_server.hpp"
#include "noteshare/sharing/dh_session.hpp"

using namespace noteshare;

namespace {

using SteadyClock = std::chrono::steady_clock;

double elapsed_ms(SteadyClock::time_point start, SteadyClock::time_point end) {
    return std::chrono::duration<double, std::milli>(end - start).count();
}

}  // namespace

int main() {
    const std::filesystem::path bench_dir =
        std::filesystem::temp_directory_path() / "noteshare_perf_bench";
    std::error_code ec;
    std::filesystem::remove_all(bench_dir, ec);
    std::filesystem::create_directories(bench_dir, ec);

    server::ServerConfig cfg;
    cfg.host = "127.0.0.1";
    cfg.db_path = (bench_dir / "bench.db").string();
    cfg.blobs_dir = (bench_dir / "blobs").string();
    cfg.jwt_secret = "benchmark-hs256-jwt-secret-key-at-least-32-characters!";
    cfg.password_pepper = "benchmark-server-pepper-2026";
    cfg.pbkdf2_iterations = 10000;

    auto srv_res = server::AppServer::create(cfg);
    if (!srv_res) {
        std::cerr << "Failed to start benchmark server: " << srv_res.error().message << "\n";
        return 1;
    }
    auto srv = std::move(srv_res.value());
    const int port = srv->start_background_ephemeral().value();
    const std::string base_url = "http://127.0.0.1:" + std::to_string(port);

    client::SecureNoteClient cli(base_url, common::default_system_clock(), 10000);
    (void)cli.register_account("alice", "BenchPass_2026!");
    auto alice = cli.login_account("alice", "BenchPass_2026!").value();

    // 1 MiB synthetic binary payload
    constexpr std::size_t kPayloadSize = 1024 * 1024;
    std::vector<std::uint8_t> plaintext(kPayloadSize);
    for (std::size_t i = 0; i < kPayloadSize; ++i) {
        plaintext[i] = static_cast<std::uint8_t>((i * 73 + 19) & 0xFF);
    }

    // Benchmark 1: AES-256-GCM Encryption + Decryption throughput
    crypto::AesGcmNoteCryptoEngine engine;
    const auto key = engine.generate_note_key().value();
    const auto aad = crypto::AesGcmNoteCryptoEngine::make_note_aad("0123456789abcdef0123456789abcdef");
    constexpr int kCryptoIters = 50;

    const auto t_enc0 = SteadyClock::now();
    crypto::EncryptedNotePayload last_enc;
    for (int i = 0; i < kCryptoIters; ++i) {
        last_enc = engine.encrypt_note(plaintext, key, aad).value();
    }
    const auto t_enc1 = SteadyClock::now();
    for (int i = 0; i < kCryptoIters; ++i) {
        auto dec = engine.decrypt_note(last_enc, key, aad);
        if (!dec) return 1;
    }
    const auto t_dec1 = SteadyClock::now();

    const double enc_ms = elapsed_ms(t_enc0, t_enc1);
    const double dec_ms = elapsed_ms(t_enc1, t_dec1);
    const double total_mib = static_cast<double>(kCryptoIters);
    const double enc_mib_s = total_mib / (enc_ms / 1000.0);
    const double dec_mib_s = total_mib / (dec_ms / 1000.0);

    // Benchmark 2: Ephemeral X25519 + HKDF-SHA256 + AES-GCM key wrap/unwrap latency
    const auto kp_b = crypto::KeyManager::generate_x25519_keypair().value();
    constexpr int kDhIters = 200;
    const auto t_dh0 = SteadyClock::now();
    for (int i = 0; i < kDhIters; ++i) {
        auto b = sharing::DhSessionEngine::wrap_note_key_for_recipient(
                     key, kp_b.public_key, "0123456789abcdef0123456789abcdef", "bob")
                     .value();
        auto u = sharing::DhSessionEngine::unwrap_note_key_as_recipient(
            b, kp_b.private_key, "0123456789abcdef0123456789abcdef", "bob");
        if (!u) return 1;
    }
    const auto t_dh1 = SteadyClock::now();
    const double dh_avg_ms = elapsed_ms(t_dh0, t_dh1) / kDhIters;

    // Benchmark 3: Binary octet-stream vs JSON+Base64URL transport (1 MiB note x 10 iterations)
    const auto packed_blob = crypto::AesGcmNoteCryptoEngine::pack_encrypted_blob(last_enc).value();
    const auto wrapped_owner_key =
        crypto::KeyManager::wrap_note_key_for_owner(key, key, "0123456789abcdef0123456789abcdef")
            .value();

    const nlohmann::json sample_json_req = {
        {"note_id", "0123456789abcdef0123456789abcdef"},
        {"original_filename", "bench.bin"},
        {"file_size", static_cast<std::int64_t>(kPayloadSize)},
        {"owner_wrapped_key", common::base64url_encode(wrapped_owner_key)},
        {"encrypted_blob", common::base64url_encode(packed_blob)}
    };
    const std::size_t json_wire_bytes = sample_json_req.dump().size();
    const std::size_t binary_wire_bytes = packed_blob.size();
    const double wire_reduction_pct =
        100.0 * (1.0 - static_cast<double>(binary_wire_bytes) / static_cast<double>(json_wire_bytes));

    constexpr int kHttpIters = 10;
    std::string sample_note_id;

    const auto t_json0 = SteadyClock::now();
    for (int i = 0; i < kHttpIters; ++i) {
        notes::UploadNoteInput in;
        in.note_id = crypto::AesGcmNoteCryptoEngine::generate_note_id().value();
        in.original_filename = "bench_json.bin";
        in.file_size = static_cast<std::int64_t>(kPayloadSize);
        in.owner_wrapped_key = wrapped_owner_key;
        in.encrypted_blob = packed_blob;
        auto u = cli.api().upload_note_json(alice.access_token, in);
        if (!u) return 1;
        auto d = cli.api().download_note_json(alice.access_token, in.note_id);
        if (!d) return 1;
        sample_note_id = in.note_id;
    }
    const auto t_json1 = SteadyClock::now();

    const auto t_bin0 = SteadyClock::now();
    for (int i = 0; i < kHttpIters; ++i) {
        notes::UploadNoteInput in;
        in.note_id = crypto::AesGcmNoteCryptoEngine::generate_note_id().value();
        in.original_filename = "bench_bin.bin";
        in.file_size = static_cast<std::int64_t>(kPayloadSize);
        in.owner_wrapped_key = wrapped_owner_key;
        in.encrypted_blob = packed_blob;
        auto u = cli.api().upload_note(alice.access_token, in);
        if (!u) return 1;
        auto d = cli.api().download_note(alice.access_token, in.note_id);
        if (!d) return 1;
    }
    const auto t_bin1 = SteadyClock::now();

    const double json_rt_ms = elapsed_ms(t_json0, t_json1) / kHttpIters;
    const double bin_rt_ms = elapsed_ms(t_bin0, t_bin1) / kHttpIters;
    const double rt_speedup_pct = 100.0 * (1.0 - bin_rt_ms / json_rt_ms);

    // Benchmark 4: Key-only GET /notes/:id/key vs full GET /notes/:id during share creation
    httplib::Client raw_http(base_url);
    auto hdrs = client::ApiClient::bearer_headers(alice.access_token);
    auto full_res = raw_http.Get(("/api/v1/notes/" + sample_note_id).c_str(), hdrs);
    auto key_res = raw_http.Get(("/api/v1/notes/" + sample_note_id + "/key").c_str(), hdrs);
    if (!full_res || !key_res) return 1;
    const std::size_t full_resp_bytes = full_res->body.size();
    const std::size_t key_resp_bytes = key_res->body.size();
    const double key_bw_saving_pct =
        100.0 * (1.0 - static_cast<double>(key_resp_bytes) / static_cast<double>(full_resp_bytes));

    std::cout << std::fixed << std::setprecision(2);
    std::cout << "============================================================\n"
              << "NoteShare Lab02 Empirical Optimization Benchmark (1 MiB file)\n"
              << "============================================================\n"
              << "[1] AES-256-GCM Throughput:\n"
              << "    Encrypt: " << enc_mib_s << " MiB/s | Decrypt: " << dec_mib_s << " MiB/s\n"
              << "[2] Ephemeral X25519 + HKDF-SHA256 + AES-GCM Key Agreement:\n"
              << "    Full sender-wrap + recipient-unwrap: " << dh_avg_ms << " ms/op\n"
              << "[3] Binary Octet-Stream vs JSON+Base64URL Transport (1 MiB):\n"
              << "    JSON+Base64 body : " << json_wire_bytes << " bytes (" << json_rt_ms
              << " ms upload+download)\n"
              << "    Binary NSEC body : " << binary_wire_bytes << " bytes (" << bin_rt_ms
              << " ms upload+download)\n"
              << "    Wire reduction   : -" << wire_reduction_pct << "% | Latency reduction: -"
              << rt_speedup_pct << "%\n"
              << "[4] Key-Only Endpoint (/notes/:id/key) vs Full Download on Share:\n"
              << "    Full GET response: " << full_resp_bytes << " bytes\n"
              << "    Key-only response: " << key_resp_bytes << " bytes (-"
              << std::setprecision(4) << key_bw_saving_pct << "% bandwidth)\n"
              << "============================================================\n";

    srv->stop();
    std::filesystem::remove_all(bench_dir, ec);
    return 0;
}
