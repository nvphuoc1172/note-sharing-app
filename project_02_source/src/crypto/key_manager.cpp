#include "noteshare/crypto/key_manager.hpp"

#include <algorithm>
#include <cctype>
#include <memory>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include "noteshare/common/encoding.hpp"

namespace noteshare::crypto {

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

struct EvpKdfDeleter {
    void operator()(EVP_KDF* k) const noexcept {
        if (k != nullptr) {
            EVP_KDF_free(k);
        }
    }
};

struct EvpKdfCtxDeleter {
    void operator()(EVP_KDF_CTX* c) const noexcept {
        if (c != nullptr) {
            EVP_KDF_CTX_free(c);
        }
    }
};

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;
using EvpKdfPtr = std::unique_ptr<EVP_KDF, EvpKdfDeleter>;
using EvpKdfCtxPtr = std::unique_ptr<EVP_KDF_CTX, EvpKdfCtxDeleter>;

constexpr const char* kMasterKeyInfo = "noteshare-v1:master-key";
constexpr const char* kAuthKeyInfo = "noteshare-v1:auth-key";

std::string owner_key_aad(std::string_view note_id) {
    return "noteshare-v1:owner-key:" + std::string(note_id);
}

std::string dh_priv_aad(std::string_view username) {
    return "noteshare-v1:dh-priv:" + KeyManager::canonical_username(username);
}

}  // namespace

std::string KeyManager::canonical_username(std::string_view username) {
    std::string out(username);
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

common::Result<std::vector<std::uint8_t>> KeyManager::hkdf_sha256(
    const std::vector<std::uint8_t>& ikm,
    const std::vector<std::uint8_t>& salt,
    std::string_view info,
    std::size_t output_len) {
    if (ikm.empty() || output_len == 0) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::InvalidInput, "HKDF requires non-empty input key material and length");
    }

    // Cache fetched OpenSSL HKDF handle across calls to avoid repeated provider table locks.
    static const EvpKdfPtr kCachedHkdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr));
    if (!kCachedHkdf) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError, "Failed to fetch OpenSSL HKDF implementation");
    }

    EvpKdfCtxPtr ctx(EVP_KDF_CTX_new(kCachedHkdf.get()));
    if (!ctx) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError, "Failed to create EVP_KDF_CTX for HKDF");
    }

    char digest_name[] = "SHA256";
    std::vector<std::uint8_t> ikm_copy = ikm;
    std::vector<std::uint8_t> salt_copy = salt;
    std::vector<std::uint8_t> info_bytes(info.begin(), info.end());

    OSSL_PARAM params[5];
    std::size_t idx = 0;
    params[idx++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest_name, 0);
    params[idx++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_KEY, ikm_copy.data(), ikm_copy.size());
    if (!salt_copy.empty()) {
        params[idx++] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_SALT, salt_copy.data(), salt_copy.size());
    }
    if (!info_bytes.empty()) {
        params[idx++] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_INFO, info_bytes.data(), info_bytes.size());
    }
    params[idx] = OSSL_PARAM_construct_end();

    std::vector<std::uint8_t> out(output_len, 0);
    const int ok = EVP_KDF_derive(ctx.get(), out.data(), out.size(), params);
    cleanse_bytes(ikm_copy);
    cleanse_bytes(salt_copy);

    if (ok != 1) {
        cleanse_bytes(out);
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError, "HKDF-SHA256 key derivation failed");
    }
    return common::Result<std::vector<std::uint8_t>>::ok(std::move(out));
}

common::Result<DerivedClientKeys> KeyManager::derive_client_keys(
    std::string_view raw_password,
    const std::vector<std::uint8_t>& kdf_salt,
    int iterations) {
    if (raw_password.empty()) {
        return common::Result<DerivedClientKeys>::fail(
            common::ErrorCode::InvalidInput, "Password must not be empty");
    }
    if (kdf_salt.size() < kSaltBytes || iterations < kMinKdfIterations ||
        iterations > kMaxKdfIterations) {
        return common::Result<DerivedClientKeys>::fail(
            common::ErrorCode::InvalidInput,
            "Invalid client KDF salt or out-of-bounds iteration count");
    }

    std::vector<std::uint8_t> master_secret(kKeyBytes, 0);
    const int pbkdf_ok = PKCS5_PBKDF2_HMAC(
        raw_password.data(),
        static_cast<int>(raw_password.size()),
        kdf_salt.data(),
        static_cast<int>(kdf_salt.size()),
        iterations,
        EVP_sha256(),
        static_cast<int>(master_secret.size()),
        master_secret.data());
    if (pbkdf_ok != 1) {
        cleanse_bytes(master_secret);
        return common::Result<DerivedClientKeys>::fail(
            common::ErrorCode::CryptoError, "Client PBKDF2-HMAC-SHA256 derivation failed");
    }

    auto master_key_res = hkdf_sha256(master_secret, kdf_salt, kMasterKeyInfo, kKeyBytes);
    auto auth_key_res = hkdf_sha256(master_secret, kdf_salt, kAuthKeyInfo, kKeyBytes);
    cleanse_bytes(master_secret);

    if (!master_key_res) {
        if (auth_key_res) {
            cleanse_bytes(auth_key_res.value());
        }
        return common::Result<DerivedClientKeys>::fail(
            master_key_res.error().code, master_key_res.error().message);
    }
    if (!auth_key_res) {
        cleanse_bytes(master_key_res.value());
        return common::Result<DerivedClientKeys>::fail(
            auth_key_res.error().code, auth_key_res.error().message);
    }

    DerivedClientKeys out;
    out.master_key = std::move(master_key_res.value());
    out.auth_password = common::base64url_encode(auth_key_res.value());
    cleanse_bytes(auth_key_res.value());
    return common::Result<DerivedClientKeys>::ok(std::move(out));
}

common::Result<X25519KeyPair> KeyManager::generate_x25519_keypair() {
    EvpPkeyCtxPtr pctx(EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr));
    if (!pctx || EVP_PKEY_keygen_init(pctx.get()) != 1) {
        return common::Result<X25519KeyPair>::fail(
            common::ErrorCode::CryptoError, "Failed to initialize X25519 keygen context");
    }

    EVP_PKEY* raw_pkey = nullptr;
    if (EVP_PKEY_keygen(pctx.get(), &raw_pkey) != 1 || raw_pkey == nullptr) {
        return common::Result<X25519KeyPair>::fail(
            common::ErrorCode::CryptoError, "X25519 key generation failed");
    }
    EvpPkeyPtr pkey(raw_pkey);

    X25519KeyPair pair;
    pair.public_key.resize(kX25519KeyBytes);
    pair.private_key.resize(kX25519KeyBytes);

    std::size_t pub_len = pair.public_key.size();
    std::size_t priv_len = pair.private_key.size();
    if (EVP_PKEY_get_raw_public_key(pkey.get(), pair.public_key.data(), &pub_len) != 1 ||
        EVP_PKEY_get_raw_private_key(pkey.get(), pair.private_key.data(), &priv_len) != 1 ||
        pub_len != kX25519KeyBytes || priv_len != kX25519KeyBytes) {
        return common::Result<X25519KeyPair>::fail(
            common::ErrorCode::CryptoError, "Failed to extract raw X25519 key bytes");
    }

    return common::Result<X25519KeyPair>::ok(std::move(pair));
}

common::Result<RegistrationKeyMaterial> KeyManager::create_registration_material(
    std::string_view username,
    std::string_view raw_password,
    int iterations) {
    if (username.empty()) {
        return common::Result<RegistrationKeyMaterial>::fail(
            common::ErrorCode::InvalidInput, "Username must not be empty");
    }

    auto salt_res = AesGcmNoteCryptoEngine::random_bytes(kSaltBytes);
    if (!salt_res) {
        return common::Result<RegistrationKeyMaterial>::fail(
            salt_res.error().code, salt_res.error().message);
    }

    auto derived_res = derive_client_keys(raw_password, salt_res.value(), iterations);
    if (!derived_res) {
        return common::Result<RegistrationKeyMaterial>::fail(
            derived_res.error().code, derived_res.error().message);
    }

    auto dh_res = generate_x25519_keypair();
    if (!dh_res) {
        return common::Result<RegistrationKeyMaterial>::fail(
            dh_res.error().code, dh_res.error().message);
    }

    auto enc_priv_res = wrap_dh_private_key(
        dh_res.value().private_key, derived_res.value().master_key, username);
    if (!enc_priv_res) {
        return common::Result<RegistrationKeyMaterial>::fail(
            enc_priv_res.error().code, enc_priv_res.error().message);
    }

    RegistrationKeyMaterial material;
    material.bundle.kdf_salt = std::move(salt_res.value());
    material.bundle.kdf_iterations = iterations;
    material.bundle.dh_public_key = std::move(dh_res.value().public_key);
    material.bundle.encrypted_dh_private_key = std::move(enc_priv_res.value());
    material.derived = std::move(derived_res.value());
    return common::Result<RegistrationKeyMaterial>::ok(std::move(material));
}

common::Result<std::vector<std::uint8_t>> KeyManager::wrap_key(
    const std::vector<std::uint8_t>& key_to_wrap,
    const std::vector<std::uint8_t>& wrapping_key,
    std::string_view aad_context) {
    if (key_to_wrap.empty()) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::InvalidInput, "Key to wrap must not be empty");
    }
    AesGcmNoteCryptoEngine engine;
    const std::vector<std::uint8_t> aad(aad_context.begin(), aad_context.end());
    auto enc_res = engine.encrypt_note(key_to_wrap, wrapping_key, aad);
    if (!enc_res) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            enc_res.error().code, enc_res.error().message);
    }

    const auto& p = enc_res.value();
    std::vector<std::uint8_t> out;
    out.reserve(p.iv_nonce.size() + p.auth_tag.size() + p.ciphertext.size());
    out.insert(out.end(), p.iv_nonce.begin(), p.iv_nonce.end());
    out.insert(out.end(), p.auth_tag.begin(), p.auth_tag.end());
    out.insert(out.end(), p.ciphertext.begin(), p.ciphertext.end());
    return common::Result<std::vector<std::uint8_t>>::ok(std::move(out));
}

common::Result<std::vector<std::uint8_t>> KeyManager::unwrap_key(
    const std::vector<std::uint8_t>& wrapped_blob,
    const std::vector<std::uint8_t>& wrapping_key,
    std::string_view aad_context) {
    constexpr std::size_t kMinWrappedSize =
        AesGcmNoteCryptoEngine::kNonceBytes + AesGcmNoteCryptoEngine::kTagBytes + 1;
    if (wrapped_blob.size() < kMinWrappedSize) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError, "Wrapped key blob is truncated or malformed");
    }

    EncryptedNotePayload payload;
    const std::size_t tag_offset = AesGcmNoteCryptoEngine::kNonceBytes;
    const std::size_t ct_offset = tag_offset + AesGcmNoteCryptoEngine::kTagBytes;

    payload.iv_nonce.assign(
        wrapped_blob.begin(), wrapped_blob.begin() + static_cast<std::ptrdiff_t>(tag_offset));
    payload.auth_tag.assign(
        wrapped_blob.begin() + static_cast<std::ptrdiff_t>(tag_offset),
        wrapped_blob.begin() + static_cast<std::ptrdiff_t>(ct_offset));
    payload.ciphertext.assign(
        wrapped_blob.begin() + static_cast<std::ptrdiff_t>(ct_offset), wrapped_blob.end());

    AesGcmNoteCryptoEngine engine;
    const std::vector<std::uint8_t> aad(aad_context.begin(), aad_context.end());
    return engine.decrypt_note(payload, wrapping_key, aad);
}

common::Result<std::vector<std::uint8_t>> KeyManager::wrap_note_key_for_owner(
    const std::vector<std::uint8_t>& note_key,
    const std::vector<std::uint8_t>& master_key,
    std::string_view note_id) {
    if (note_key.size() != kKeyBytes || note_id.empty()) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::InvalidInput, "Invalid note key size or empty note_id");
    }
    return wrap_key(note_key, master_key, owner_key_aad(note_id));
}

common::Result<std::vector<std::uint8_t>> KeyManager::unwrap_note_key_for_owner(
    const std::vector<std::uint8_t>& wrapped_note_key,
    const std::vector<std::uint8_t>& master_key,
    std::string_view note_id) {
    if (note_id.empty()) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::InvalidInput, "note_id must not be empty");
    }
    auto res = unwrap_key(wrapped_note_key, master_key, owner_key_aad(note_id));
    if (!res) {
        return res;
    }
    if (res.value().size() != kKeyBytes) {
        cleanse_bytes(res.value());
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError, "Unwrapped note key has unexpected length");
    }
    return res;
}

common::Result<std::vector<std::uint8_t>> KeyManager::wrap_dh_private_key(
    const std::vector<std::uint8_t>& dh_private_key,
    const std::vector<std::uint8_t>& master_key,
    std::string_view username) {
    if (dh_private_key.size() != kX25519KeyBytes || username.empty()) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::InvalidInput, "Invalid X25519 private key size or username");
    }
    return wrap_key(dh_private_key, master_key, dh_priv_aad(username));
}

common::Result<std::vector<std::uint8_t>> KeyManager::unwrap_dh_private_key(
    const std::vector<std::uint8_t>& encrypted_dh_private_key,
    const std::vector<std::uint8_t>& master_key,
    std::string_view username) {
    if (username.empty()) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::InvalidInput, "Username must not be empty");
    }
    auto res = unwrap_key(encrypted_dh_private_key, master_key, dh_priv_aad(username));
    if (!res) {
        return res;
    }
    if (res.value().size() != kX25519KeyBytes) {
        cleanse_bytes(res.value());
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError, "Unwrapped X25519 private key has unexpected length");
    }
    return res;
}

common::Result<std::string> KeyManager::public_key_fingerprint(
    const std::vector<std::uint8_t>& dh_public_key) {
    if (dh_public_key.size() != kX25519KeyBytes) {
        return common::Result<std::string>::fail(
            common::ErrorCode::InvalidInput, "X25519 public key must be exactly 32 bytes");
    }

    static constexpr std::string_view kDomain = "noteshare-v1:x25519-pub:";
    std::vector<std::uint8_t> input;
    input.reserve(kDomain.size() + dh_public_key.size());
    input.insert(input.end(), kDomain.begin(), kDomain.end());
    input.insert(input.end(), dh_public_key.begin(), dh_public_key.end());

    std::vector<std::uint8_t> digest(EVP_MAX_MD_SIZE, 0);
    unsigned int digest_len = 0;
    if (EVP_Digest(input.data(), input.size(), digest.data(), &digest_len, EVP_sha256(), nullptr) !=
            1 ||
        digest_len != 32) {
        return common::Result<std::string>::fail(
            common::ErrorCode::CryptoError, "SHA-256 fingerprint computation failed");
    }
    digest.resize(digest_len);

    const std::string hex = common::hex_encode(digest);
    std::string formatted;
    formatted.reserve(hex.size() + 7);
    for (std::size_t i = 0; i < hex.size(); ++i) {
        if (i > 0 && (i % 8) == 0) {
            formatted.push_back(':');
        }
        formatted.push_back(hex[i]);
    }
    return common::Result<std::string>::ok(std::move(formatted));
}

common::Result<std::string> KeyManager::normalize_fingerprint(std::string_view fingerprint) {
    std::string hex;
    hex.reserve(64);
    for (char c : fingerprint) {
        if (c == ':' || c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            continue;
        }
        const auto uc = static_cast<unsigned char>(c);
        if ((uc >= '0' && uc <= '9') || (uc >= 'a' && uc <= 'f')) {
            hex.push_back(c);
        } else if (uc >= 'A' && uc <= 'F') {
            hex.push_back(static_cast<char>(std::tolower(uc)));
        } else {
            return common::Result<std::string>::fail(
                common::ErrorCode::InvalidInput,
                "Fingerprint contains invalid non-hexadecimal characters");
        }
    }
    if (hex.size() != 64) {
        return common::Result<std::string>::fail(
            common::ErrorCode::InvalidInput,
            "Fingerprint must contain exactly 64 hexadecimal characters (SHA-256)");
    }
    return common::Result<std::string>::ok(std::move(hex));
}

common::Result<bool> KeyManager::verify_public_key_fingerprint(
    const std::vector<std::uint8_t>& dh_public_key,
    std::string_view expected_fingerprint) {
    auto expected_norm = normalize_fingerprint(expected_fingerprint);
    if (!expected_norm) {
        return common::Result<bool>::fail(
            expected_norm.error().code, expected_norm.error().message);
    }

    auto actual_fp = public_key_fingerprint(dh_public_key);
    if (!actual_fp) {
        return common::Result<bool>::fail(actual_fp.error().code, actual_fp.error().message);
    }

    auto actual_norm = normalize_fingerprint(actual_fp.value());
    if (!actual_norm) {
        return common::Result<bool>::fail(actual_norm.error().code, actual_norm.error().message);
    }

    const bool matches =
        CRYPTO_memcmp(actual_norm.value().data(), expected_norm.value().data(), 64) == 0;
    return common::Result<bool>::ok(matches);
}

}  // namespace noteshare::crypto
