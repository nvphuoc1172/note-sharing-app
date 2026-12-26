#include <cctype>
#include <cstdint>
#include <string>
#include <vector>

#include "noteshare/common/encoding.hpp"
#include "noteshare/crypto/key_manager.hpp"
#include "noteshare/crypto/note_crypto.hpp"
#include "noteshare/sharing/dh_session.hpp"
#include "test_framework.hpp"

using namespace noteshare;

TEST_CASE(aes_gcm_roundtrip_preserves_text_binary_and_empty_payloads) {
    crypto::AesGcmNoteCryptoEngine engine;
    auto key_res = engine.generate_note_key();
    REQUIRE_TRUE(key_res.is_ok());
    REQUIRE_EQ(key_res.value().size(), crypto::AesGcmNoteCryptoEngine::kKeyBytes);

    const auto aad = crypto::AesGcmNoteCryptoEngine::make_note_aad("0123456789abcdef0123456789abcdef");

    // 1. Empty payload (0 bytes)
    {
        const std::vector<std::uint8_t> empty_pt;
        auto enc = engine.encrypt_note(empty_pt, key_res.value(), aad);
        REQUIRE_TRUE(enc.is_ok());
        REQUIRE_EQ(enc.value().ciphertext.size(), std::size_t{0});
        auto dec = engine.decrypt_note(enc.value(), key_res.value(), aad);
        REQUIRE_TRUE(dec.is_ok());
        REQUIRE_EQ(dec.value().size(), std::size_t{0});
    }

    // 2. Arbitrary binary bytes (0x00..0xFF repeated)
    {
        std::vector<std::uint8_t> binary_pt;
        binary_pt.reserve(1024);
        for (int i = 0; i < 1024; ++i) {
            binary_pt.push_back(static_cast<std::uint8_t>(i & 0xFF));
        }
        auto enc1 = engine.encrypt_note(binary_pt, key_res.value(), aad);
        auto enc2 = engine.encrypt_note(binary_pt, key_res.value(), aad);
        REQUIRE_TRUE(enc1.is_ok());
        REQUIRE_TRUE(enc2.is_ok());
        // Fresh random nonces -> distinct ciphertexts
        REQUIRE_NE(enc1.value().iv_nonce, enc2.value().iv_nonce);
        REQUIRE_NE(enc1.value().ciphertext, enc2.value().ciphertext);

        auto dec = engine.decrypt_note(enc1.value(), key_res.value(), aad);
        REQUIRE_TRUE(dec.is_ok());
        REQUIRE_EQ(dec.value(), binary_pt);
    }
}

TEST_CASE(nsec_binary_blob_pack_and_unpack_validates_magic_and_version) {
    crypto::AesGcmNoteCryptoEngine engine;
    auto key = engine.generate_note_key().value();
    const std::string text = "Top secret Lab02 note!";
    const std::vector<std::uint8_t> pt(text.begin(), text.end());
    const auto aad = crypto::AesGcmNoteCryptoEngine::make_note_aad("abcdef0123456789abcdef0123456789");

    auto enc = engine.encrypt_note(pt, key, aad);
    REQUIRE_TRUE(enc.is_ok());

    auto blob = crypto::AesGcmNoteCryptoEngine::pack_encrypted_blob(enc.value());
    REQUIRE_TRUE(blob.is_ok());
    REQUIRE_EQ(
        blob.value().size(),
        crypto::AesGcmNoteCryptoEngine::kBlobHeaderBytes + pt.size());
    REQUIRE_EQ(blob.value()[0], static_cast<std::uint8_t>('N'));
    REQUIRE_EQ(blob.value()[1], static_cast<std::uint8_t>('S'));
    REQUIRE_EQ(blob.value()[2], static_cast<std::uint8_t>('E'));
    REQUIRE_EQ(blob.value()[3], static_cast<std::uint8_t>('C'));
    REQUIRE_EQ(blob.value()[4], std::uint8_t{0x01});

    auto unpacked = crypto::AesGcmNoteCryptoEngine::unpack_encrypted_blob(blob.value());
    REQUIRE_TRUE(unpacked.is_ok());
    auto dec = engine.decrypt_note(unpacked.value(), key, aad);
    REQUIRE_TRUE(dec.is_ok());
    REQUIRE_EQ(dec.value(), pt);

    // Corrupt magic
    auto bad_magic = blob.value();
    bad_magic[0] = 'X';
    REQUIRE_FALSE(crypto::AesGcmNoteCryptoEngine::unpack_encrypted_blob(bad_magic).is_ok());

    // Unsupported version
    auto bad_ver = blob.value();
    bad_ver[4] = 0x02;
    REQUIRE_FALSE(crypto::AesGcmNoteCryptoEngine::unpack_encrypted_blob(bad_ver).is_ok());

    // Truncated header
    std::vector<std::uint8_t> truncated(10, 0);
    REQUIRE_FALSE(crypto::AesGcmNoteCryptoEngine::unpack_encrypted_blob(truncated).is_ok());
}

TEST_CASE(aes_gcm_rejects_tampered_ciphertext_tag_nonce_and_aad) {
    crypto::AesGcmNoteCryptoEngine engine;
    auto key = engine.generate_note_key().value();
    const std::string text = "Integrity check payload for AES-256-GCM";
    const std::vector<std::uint8_t> pt(text.begin(), text.end());
    const auto aad = crypto::AesGcmNoteCryptoEngine::make_note_aad("11111111111111111111111111111111");

    auto enc = engine.encrypt_note(pt, key, aad).value();

    // Flip 1 bit in ciphertext
    {
        auto tampered = enc;
        tampered.ciphertext[5] ^= 0x01;
        auto res = engine.decrypt_note(tampered, key, aad);
        REQUIRE_FALSE(res.is_ok());
        REQUIRE_EQ(res.error().code, common::ErrorCode::CryptoError);
    }

    // Flip 1 bit in tag
    {
        auto tampered = enc;
        tampered.auth_tag[0] ^= 0x80;
        auto res = engine.decrypt_note(tampered, key, aad);
        REQUIRE_FALSE(res.is_ok());
        REQUIRE_EQ(res.error().code, common::ErrorCode::CryptoError);
    }

    // Flip 1 bit in nonce
    {
        auto tampered = enc;
        tampered.iv_nonce[3] ^= 0x10;
        auto res = engine.decrypt_note(tampered, key, aad);
        REQUIRE_FALSE(res.is_ok());
        REQUIRE_EQ(res.error().code, common::ErrorCode::CryptoError);
    }

    // Mismatched AAD (e.g., ciphertext swapped to another note_id)
    {
        const auto wrong_aad =
            crypto::AesGcmNoteCryptoEngine::make_note_aad("22222222222222222222222222222222");
        auto res = engine.decrypt_note(enc, key, wrong_aad);
        REQUIRE_FALSE(res.is_ok());
        REQUIRE_EQ(res.error().code, common::ErrorCode::CryptoError);
    }
}

TEST_CASE(aes_gcm_rejects_wrong_note_key) {
    crypto::AesGcmNoteCryptoEngine engine;
    auto key1 = engine.generate_note_key().value();
    auto key2 = engine.generate_note_key().value();
    REQUIRE_NE(key1, key2);

    const std::vector<std::uint8_t> pt = {'h', 'e', 'l', 'l', 'o'};
    const auto aad = crypto::AesGcmNoteCryptoEngine::make_note_aad("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");

    auto enc = engine.encrypt_note(pt, key1, aad).value();
    auto res = engine.decrypt_note(enc, key2, aad);
    REQUIRE_FALSE(res.is_ok());
    REQUIRE_EQ(res.error().code, common::ErrorCode::CryptoError);
}

TEST_CASE(client_kdf_splits_independent_master_key_and_auth_password) {
    auto salt = crypto::AesGcmNoteCryptoEngine::random_bytes(16).value();
    auto k1 = crypto::KeyManager::derive_client_keys("MyStrongPass_2026!", salt, 10000);
    auto k2 = crypto::KeyManager::derive_client_keys("MyStrongPass_2026!", salt, 10000);
    REQUIRE_TRUE(k1.is_ok());
    REQUIRE_TRUE(k2.is_ok());

    REQUIRE_EQ(k1.value().master_key, k2.value().master_key);
    REQUIRE_EQ(k1.value().auth_password, k2.value().auth_password);
    REQUIRE_NE(k1.value().auth_password, std::string("MyStrongPass_2026!"));
    REQUIRE_NE(common::base64url_encode(k1.value().master_key), k1.value().auth_password);

    // Different salt -> completely different master_key and auth_password
    auto salt2 = crypto::AesGcmNoteCryptoEngine::random_bytes(16).value();
    auto k3 = crypto::KeyManager::derive_client_keys("MyStrongPass_2026!", salt2, 10000);
    REQUIRE_TRUE(k3.is_ok());
    REQUIRE_NE(k1.value().master_key, k3.value().master_key);
    REQUIRE_NE(k1.value().auth_password, k3.value().auth_password);
}

TEST_CASE(owner_note_key_wrap_and_unwrap_binds_note_id_aad) {
    crypto::AesGcmNoteCryptoEngine engine;
    auto master_key = engine.generate_note_key().value();
    auto other_master = engine.generate_note_key().value();
    auto note_key = engine.generate_note_key().value();

    const std::string note_id = "0123456789abcdef0123456789abcdef";
    auto wrapped = crypto::KeyManager::wrap_note_key_for_owner(note_key, master_key, note_id);
    REQUIRE_TRUE(wrapped.is_ok());
    REQUIRE_EQ(wrapped.value().size(), std::size_t{60});

    auto unwrapped =
        crypto::KeyManager::unwrap_note_key_for_owner(wrapped.value(), master_key, note_id);
    REQUIRE_TRUE(unwrapped.is_ok());
    REQUIRE_EQ(unwrapped.value(), note_key);

    // Wrong note_id AAD rejected
    REQUIRE_FALSE(crypto::KeyManager::unwrap_note_key_for_owner(
                      wrapped.value(), master_key, "ffffffffffffffffffffffffffffffff")
                      .is_ok());
    // Wrong master key rejected
    REQUIRE_FALSE(
        crypto::KeyManager::unwrap_note_key_for_owner(wrapped.value(), other_master, note_id)
            .is_ok());
}

TEST_CASE(dh_private_key_wrap_and_unwrap_binds_username_and_rejects_wrong_master_key) {
    auto reg = crypto::KeyManager::create_registration_material("AliceUser", "Pass_2026!", 10000);
    REQUIRE_TRUE(reg.is_ok());

    // Case-insensitive canonical username succeeds
    auto priv1 = crypto::KeyManager::unwrap_dh_private_key(
        reg.value().bundle.encrypted_dh_private_key, reg.value().derived.master_key, "aliceuser");
    REQUIRE_TRUE(priv1.is_ok());
    REQUIRE_EQ(priv1.value().size(), std::size_t{32});

    // Different username AAD fails
    REQUIRE_FALSE(crypto::KeyManager::unwrap_dh_private_key(
                      reg.value().bundle.encrypted_dh_private_key,
                      reg.value().derived.master_key,
                      "bobuser")
                      .is_ok());

    // Wrong password derived master key fails
    auto wrong_keys = crypto::KeyManager::derive_client_keys(
                          "WrongPass_2026!", reg.value().bundle.kdf_salt, 10000)
                          .value();
    REQUIRE_FALSE(crypto::KeyManager::unwrap_dh_private_key(
                      reg.value().bundle.encrypted_dh_private_key,
                      wrong_keys.master_key,
                      "AliceUser")
                      .is_ok());
}

TEST_CASE(x25519_ephemeral_dh_agrees_on_identical_shared_secret_and_unwraps_note_key) {
    auto bob_keys = crypto::KeyManager::generate_x25519_keypair().value();
    crypto::AesGcmNoteCryptoEngine engine;
    auto note_key = engine.generate_note_key().value();
    const std::string note_id = "fedcba9876543210fedcba9876543210";

    auto wrapped_bundle = sharing::DhSessionEngine::wrap_note_key_for_recipient(
        note_key, bob_keys.public_key, note_id, "bob");
    REQUIRE_TRUE(wrapped_bundle.is_ok());
    REQUIRE_EQ(wrapped_bundle.value().eph_public_key.size(), std::size_t{32});
    REQUIRE_EQ(wrapped_bundle.value().share_salt.size(), std::size_t{16});
    REQUIRE_EQ(wrapped_bundle.value().wrapped_note_key.size(), std::size_t{60});

    auto recovered_key = sharing::DhSessionEngine::unwrap_note_key_as_recipient(
        wrapped_bundle.value(), bob_keys.private_key, note_id, "bob");
    REQUIRE_TRUE(recovered_key.is_ok());
    REQUIRE_EQ(recovered_key.value(), note_key);
}

TEST_CASE(x25519_rejects_all_zero_low_order_public_key) {
    auto alice = crypto::KeyManager::generate_x25519_keypair().value();
    const std::vector<std::uint8_t> all_zero_pub(32, 0x00);
    auto res = sharing::DhSessionEngine::compute_x25519_shared_secret(
        alice.private_key, all_zero_pub);
    REQUIRE_FALSE(res.is_ok());
    REQUIRE_EQ(res.error().code, common::ErrorCode::CryptoError);
}

TEST_CASE(dh_share_unwrap_rejects_wrong_recipient_or_tampered_metadata) {
    auto bob = crypto::KeyManager::generate_x25519_keypair().value();
    auto charlie = crypto::KeyManager::generate_x25519_keypair().value();
    crypto::AesGcmNoteCryptoEngine engine;
    auto note_key = engine.generate_note_key().value();
    const std::string note_id = "00112233445566778899aabbccddeeff";

    auto bundle = sharing::DhSessionEngine::wrap_note_key_for_recipient(
                      note_key, bob.public_key, note_id, "bob")
                      .value();

    // Charlie's private key cannot unwrap Bob's bundle
    REQUIRE_FALSE(sharing::DhSessionEngine::unwrap_note_key_as_recipient(
                      bundle, charlie.private_key, note_id, "bob")
                      .is_ok());

    // Wrong recipient username context fails HKDF/AAD
    REQUIRE_FALSE(sharing::DhSessionEngine::unwrap_note_key_as_recipient(
                      bundle, bob.private_key, note_id, "charlie")
                      .is_ok());

    // Wrong note_id fails HKDF/AAD
    REQUIRE_FALSE(sharing::DhSessionEngine::unwrap_note_key_as_recipient(
                      bundle, bob.private_key, "ffeeddccbbaa99887766554433221100", "bob")
                      .is_ok());

    // Tampered share_salt fails
    auto bad_salt = bundle;
    bad_salt.share_salt[0] ^= 0xFF;
    REQUIRE_FALSE(sharing::DhSessionEngine::unwrap_note_key_as_recipient(
                      bad_salt, bob.private_key, note_id, "bob")
                      .is_ok());
}

TEST_CASE(x25519_public_key_fingerprint_is_deterministic_and_verifies_normalized_formats) {
    auto bob = crypto::KeyManager::generate_x25519_keypair().value();
    auto eve = crypto::KeyManager::generate_x25519_keypair().value();

    auto fp1 = crypto::KeyManager::public_key_fingerprint(bob.public_key);
    auto fp2 = crypto::KeyManager::public_key_fingerprint(bob.public_key);
    auto eve_fp = crypto::KeyManager::public_key_fingerprint(eve.public_key);
    REQUIRE_TRUE(fp1.is_ok());
    REQUIRE_TRUE(fp2.is_ok());
    REQUIRE_TRUE(eve_fp.is_ok());
    REQUIRE_EQ(fp1.value(), fp2.value());
    REQUIRE_EQ(fp1.value().size(), std::size_t{71});  // 64 hex + 7 colons
    REQUIRE_NE(fp1.value(), eve_fp.value());

    // Accepts exact formatted fingerprint
    auto ok_exact = crypto::KeyManager::verify_public_key_fingerprint(bob.public_key, fp1.value());
    REQUIRE_TRUE(ok_exact.is_ok());
    REQUIRE_TRUE(ok_exact.value());

    // Accepts uppercase raw hex without colons and surrounding whitespace
    std::string raw_upper;
    for (char c : fp1.value()) {
        if (c != ':') {
            raw_upper.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
        }
    }
    auto ok_norm = crypto::KeyManager::verify_public_key_fingerprint(
        bob.public_key, "  " + raw_upper + "\n");
    REQUIRE_TRUE(ok_norm.is_ok());
    REQUIRE_TRUE(ok_norm.value());

    // Mismatched fingerprint returns false (not an input parse error)
    auto mismatch = crypto::KeyManager::verify_public_key_fingerprint(bob.public_key, eve_fp.value());
    REQUIRE_TRUE(mismatch.is_ok());
    REQUIRE_FALSE(mismatch.value());

    // Malformed fingerprints fail with InvalidInput
    auto bad_len = crypto::KeyManager::verify_public_key_fingerprint(bob.public_key, "deadbeef");
    REQUIRE_FALSE(bad_len.is_ok());
    REQUIRE_EQ(bad_len.error().code, common::ErrorCode::InvalidInput);

    auto bad_hex = crypto::KeyManager::verify_public_key_fingerprint(
        bob.public_key, std::string(64, 'z'));
    REQUIRE_FALSE(bad_hex.is_ok());
    REQUIRE_EQ(bad_hex.error().code, common::ErrorCode::InvalidInput);
}

TEST_CASE(x25519_public_key_fingerprint_rejects_invalid_key_length) {
    const std::vector<std::uint8_t> short_key(16, 0x42);
    auto res = crypto::KeyManager::public_key_fingerprint(short_key);
    REQUIRE_FALSE(res.is_ok());
    REQUIRE_EQ(res.error().code, common::ErrorCode::InvalidInput);
}

TEST_CASE(kdf_iterations_out_of_bounds_is_rejected_to_prevent_client_dos) {
    auto salt = crypto::AesGcmNoteCryptoEngine::random_bytes(16).value();

    auto too_low = crypto::KeyManager::derive_client_keys("ValidPass_2026!", salt, 9999);
    REQUIRE_FALSE(too_low.is_ok());
    REQUIRE_EQ(too_low.error().code, common::ErrorCode::InvalidInput);

    auto too_high = crypto::KeyManager::derive_client_keys("ValidPass_2026!", salt, 2000001);
    REQUIRE_FALSE(too_high.is_ok());
    REQUIRE_EQ(too_high.error().code, common::ErrorCode::InvalidInput);
}

TEST_CASE(mutual_x25519_dh_authenticates_sender_and_rejects_impersonation) {
    auto alice = crypto::KeyManager::generate_x25519_keypair().value();
    auto bob = crypto::KeyManager::generate_x25519_keypair().value();
    auto eve = crypto::KeyManager::generate_x25519_keypair().value();

    crypto::AesGcmNoteCryptoEngine engine;
    auto note_key = engine.generate_note_key().value();
    const std::string note_id = "1234567890abcdef1234567890abcdef";

    auto bundle = sharing::DhSessionEngine::wrap_note_key_mutual(
        note_key, alice.private_key, alice.public_key, bob.public_key, note_id, "alice", "bob");
    REQUIRE_TRUE(bundle.is_ok());

    auto unwrapped = sharing::DhSessionEngine::unwrap_note_key_mutual(
        bundle.value(),
        alice.public_key,
        bob.private_key,
        bob.public_key,
        note_id,
        "alice",
        "bob");
    REQUIRE_TRUE(unwrapped.is_ok());
    REQUIRE_EQ(unwrapped.value(), note_key);

    // Impersonation: Eve wraps with Eve's private key while claiming Alice's public key
    auto forged = sharing::DhSessionEngine::wrap_note_key_mutual(
        note_key, eve.private_key, alice.public_key, bob.public_key, note_id, "alice", "bob");
    REQUIRE_TRUE(forged.is_ok());

    auto forged_unwrap = sharing::DhSessionEngine::unwrap_note_key_mutual(
        forged.value(),
        alice.public_key,
        bob.private_key,
        bob.public_key,
        note_id,
        "alice",
        "bob");
    REQUIRE_FALSE(forged_unwrap.is_ok());
    REQUIRE_EQ(forged_unwrap.error().code, common::ErrorCode::CryptoError);
}

int main() {
    return noteshare::testing::run_all_tests("crypto_unit_tests");
}
