#include "noteshare/sharing/dh_session.hpp"

#include <array>
#include <memory>

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include "noteshare/crypto/key_manager.hpp"
#include "noteshare/crypto/note_crypto.hpp"

namespace noteshare::sharing {

namespace {

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept {
        if (p != nullptr) {
            EVP_PKEY_free(p);
        }
    }
};

struct EvpPkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* c) const noexcept {
        if (c != nullptr) {
            EVP_PKEY_CTX_free(c);
        }
    }
};

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;

}  // namespace

std::string DhSessionEngine::make_share_context(
    std::string_view note_id,
    std::string_view recipient_username) {
    return "noteshare-v1:share:" + std::string(note_id) + ":" +
           crypto::KeyManager::canonical_username(recipient_username);
}

common::Result<std::vector<std::uint8_t>> DhSessionEngine::compute_x25519_shared_secret(
    const std::vector<std::uint8_t>& my_private_key,
    const std::vector<std::uint8_t>& peer_public_key) {
    if (my_private_key.size() != kX25519KeyBytes || peer_public_key.size() != kX25519KeyBytes) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::InvalidInput, "X25519 keys must be exactly 32 bytes");
    }

    EvpPkeyPtr priv_pkey(EVP_PKEY_new_raw_private_key(
        EVP_PKEY_X25519, nullptr, my_private_key.data(), my_private_key.size()));
    EvpPkeyPtr pub_pkey(EVP_PKEY_new_raw_public_key(
        EVP_PKEY_X25519, nullptr, peer_public_key.data(), peer_public_key.size()));
    if (!priv_pkey || !pub_pkey) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError, "Failed to load raw X25519 keys");
    }

    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new(priv_pkey.get(), nullptr));
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1 ||
        EVP_PKEY_derive_set_peer(ctx.get(), pub_pkey.get()) != 1) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError, "Failed to initialize X25519 key agreement");
    }

    std::size_t secret_len = 0;
    if (EVP_PKEY_derive(ctx.get(), nullptr, &secret_len) != 1 || secret_len != kX25519KeyBytes) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError, "Failed to determine X25519 shared secret length");
    }

    std::vector<std::uint8_t> secret(secret_len, 0);
    if (EVP_PKEY_derive(ctx.get(), secret.data(), &secret_len) != 1) {
        crypto::cleanse_bytes(secret);
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError, "X25519 key derivation failed");
    }

    // RFC 7748 Section 6.1: reject all-zero shared secret (low-order peer public key).
    const std::array<std::uint8_t, kX25519KeyBytes> all_zero{};
    if (CRYPTO_memcmp(secret.data(), all_zero.data(), kX25519KeyBytes) == 0) {
        crypto::cleanse_bytes(secret);
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError,
            "X25519 derived an all-zero shared secret (invalid peer public key)");
    }

    return common::Result<std::vector<std::uint8_t>>::ok(std::move(secret));
}

common::Result<std::vector<std::uint8_t>> DhSessionEngine::derive_session_key(
    const std::vector<std::uint8_t>& shared_secret,
    const std::vector<std::uint8_t>& share_salt,
    std::string_view note_id,
    std::string_view recipient_username) {
    if (shared_secret.size() != kX25519KeyBytes || share_salt.size() != kShareSaltBytes ||
        note_id.empty() || recipient_username.empty()) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::InvalidInput, "Invalid parameters for DH session key derivation");
    }
    const std::string context = make_share_context(note_id, recipient_username);
    return crypto::KeyManager::hkdf_sha256(shared_secret, share_salt, context, kSessionKeyBytes);
}

common::Result<WrappedShareKeyBundle> DhSessionEngine::wrap_note_key_for_recipient(
    const std::vector<std::uint8_t>& note_key,
    const std::vector<std::uint8_t>& recipient_dh_public_key,
    std::string_view note_id,
    std::string_view recipient_username) {
    if (note_key.size() != crypto::KeyManager::kKeyBytes ||
        recipient_dh_public_key.size() != kX25519KeyBytes ||
        note_id.empty() || recipient_username.empty()) {
        return common::Result<WrappedShareKeyBundle>::fail(
            common::ErrorCode::InvalidInput,
            "Invalid note key, recipient DH public key, note_id, or recipient username");
    }

    auto eph_res = crypto::KeyManager::generate_x25519_keypair();
    if (!eph_res) {
        return common::Result<WrappedShareKeyBundle>::fail(
            eph_res.error().code, eph_res.error().message);
    }

    auto salt_res = crypto::AesGcmNoteCryptoEngine::random_bytes(kShareSaltBytes);
    if (!salt_res) {
        return common::Result<WrappedShareKeyBundle>::fail(
            salt_res.error().code, salt_res.error().message);
    }

    auto secret_res =
        compute_x25519_shared_secret(eph_res.value().private_key, recipient_dh_public_key);
    // Destroy ephemeral private key immediately after computing shared secret.
    crypto::cleanse_bytes(eph_res.value().private_key);
    if (!secret_res) {
        return common::Result<WrappedShareKeyBundle>::fail(
            secret_res.error().code, secret_res.error().message);
    }

    auto session_key_res =
        derive_session_key(secret_res.value(), salt_res.value(), note_id, recipient_username);
    crypto::cleanse_bytes(secret_res.value());
    if (!session_key_res) {
        return common::Result<WrappedShareKeyBundle>::fail(
            session_key_res.error().code, session_key_res.error().message);
    }

    const std::string context = make_share_context(note_id, recipient_username);
    auto wrapped_res = crypto::KeyManager::wrap_key(note_key, session_key_res.value(), context);
    crypto::cleanse_bytes(session_key_res.value());
    if (!wrapped_res) {
        return common::Result<WrappedShareKeyBundle>::fail(
            wrapped_res.error().code, wrapped_res.error().message);
    }

    WrappedShareKeyBundle bundle;
    bundle.eph_public_key = std::move(eph_res.value().public_key);
    bundle.share_salt = std::move(salt_res.value());
    bundle.wrapped_note_key = std::move(wrapped_res.value());
    return common::Result<WrappedShareKeyBundle>::ok(std::move(bundle));
}

common::Result<std::vector<std::uint8_t>> DhSessionEngine::unwrap_note_key_as_recipient(
    const WrappedShareKeyBundle& bundle,
    const std::vector<std::uint8_t>& recipient_dh_private_key,
    std::string_view note_id,
    std::string_view recipient_username) {
    if (recipient_dh_private_key.size() != kX25519KeyBytes ||
        bundle.eph_public_key.size() != kX25519KeyBytes ||
        bundle.share_salt.size() != kShareSaltBytes ||
        note_id.empty() || recipient_username.empty()) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::InvalidInput, "Malformed share key bundle or recipient private key");
    }

    auto secret_res =
        compute_x25519_shared_secret(recipient_dh_private_key, bundle.eph_public_key);
    if (!secret_res) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            secret_res.error().code, secret_res.error().message);
    }

    auto session_key_res =
        derive_session_key(secret_res.value(), bundle.share_salt, note_id, recipient_username);
    crypto::cleanse_bytes(secret_res.value());
    if (!session_key_res) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            session_key_res.error().code, session_key_res.error().message);
    }

    const std::string context = make_share_context(note_id, recipient_username);
    auto note_key_res =
        crypto::KeyManager::unwrap_key(bundle.wrapped_note_key, session_key_res.value(), context);
    crypto::cleanse_bytes(session_key_res.value());
    if (!note_key_res) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            note_key_res.error().code, note_key_res.error().message);
    }

    if (note_key_res.value().size() != crypto::KeyManager::kKeyBytes) {
        crypto::cleanse_bytes(note_key_res.value());
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError, "Unwrapped shared note key has unexpected length");
    }

    return note_key_res;
}

}  // namespace noteshare::sharing
