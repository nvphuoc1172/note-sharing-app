#include "noteshare/crypto/note_crypto.hpp"

#include <cstring>
#include <limits>
#include <memory>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include "noteshare/common/encoding.hpp"

namespace noteshare::crypto {

namespace {

struct EvpCipherCtxDeleter {
    void operator()(EVP_CIPHER_CTX* ctx) const noexcept {
        if (ctx != nullptr) {
            EVP_CIPHER_CTX_free(ctx);
        }
    }
};

using EvpCipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, EvpCipherCtxDeleter>;

}  // namespace

void cleanse_bytes(std::vector<std::uint8_t>& buffer) noexcept {
    if (!buffer.empty()) {
        OPENSSL_cleanse(buffer.data(), buffer.size());
        buffer.clear();
    }
}

void cleanse_string(std::string& text) noexcept {
    if (!text.empty()) {
        OPENSSL_cleanse(text.data(), text.size());
        text.clear();
    }
}

common::Result<std::vector<std::uint8_t>> AesGcmNoteCryptoEngine::random_bytes(
    std::size_t count) {
    if (count > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::InvalidInput, "Requested random byte count is too large");
    }
    std::vector<std::uint8_t> out(count, 0);
    if (count == 0) {
        return common::Result<std::vector<std::uint8_t>>::ok(std::move(out));
    }
    if (RAND_bytes(out.data(), static_cast<int>(out.size())) != 1) {
        cleanse_bytes(out);
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError, "CSPRNG failed to generate random bytes");
    }
    return common::Result<std::vector<std::uint8_t>>::ok(std::move(out));
}

common::Result<std::string> AesGcmNoteCryptoEngine::generate_note_id() {
    auto raw = random_bytes(16);
    if (!raw) {
        return common::Result<std::string>::fail(raw.error().code, raw.error().message);
    }
    return common::Result<std::string>::ok(common::hex_encode(raw.value()));
}

std::vector<std::uint8_t> AesGcmNoteCryptoEngine::make_note_aad(std::string_view note_id) {
    const std::string aad_str = "NSECv1:" + std::string(note_id);
    return std::vector<std::uint8_t>(aad_str.begin(), aad_str.end());
}

common::Result<std::vector<std::uint8_t>> AesGcmNoteCryptoEngine::generate_note_key() {
    return random_bytes(kKeyBytes);
}

common::Result<EncryptedNotePayload> AesGcmNoteCryptoEngine::encrypt_note(
    const std::vector<std::uint8_t>& plaintext,
    const std::vector<std::uint8_t>& note_key,
    const std::vector<std::uint8_t>& associated_data) {
    if (note_key.size() != kKeyBytes) {
        return common::Result<EncryptedNotePayload>::fail(
            common::ErrorCode::InvalidInput, "AES-256-GCM requires a 32-byte key");
    }
    if (plaintext.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        associated_data.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return common::Result<EncryptedNotePayload>::fail(
            common::ErrorCode::InvalidInput, "Input payload exceeds OpenSSL EVP chunk limit");
    }

    auto nonce_res = random_bytes(kNonceBytes);
    if (!nonce_res) {
        return common::Result<EncryptedNotePayload>::fail(
            nonce_res.error().code, nonce_res.error().message);
    }

    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        return common::Result<EncryptedNotePayload>::fail(
            common::ErrorCode::CryptoError, "Failed to allocate EVP_CIPHER_CTX");
    }

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(
            ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kNonceBytes), nullptr) != 1 ||
        EVP_EncryptInit_ex(
            ctx.get(), nullptr, nullptr, note_key.data(), nonce_res.value().data()) != 1) {
        return common::Result<EncryptedNotePayload>::fail(
            common::ErrorCode::CryptoError, "Failed to initialize AES-256-GCM encryption");
    }

    int len = 0;
    if (!associated_data.empty()) {
        if (EVP_EncryptUpdate(
                ctx.get(),
                nullptr,
                &len,
                associated_data.data(),
                static_cast<int>(associated_data.size())) != 1) {
            return common::Result<EncryptedNotePayload>::fail(
                common::ErrorCode::CryptoError, "Failed to authenticate AAD in AES-256-GCM");
        }
    }

    std::vector<std::uint8_t> ciphertext(plaintext.size(), 0);
    int total_len = 0;
    if (!plaintext.empty()) {
        if (EVP_EncryptUpdate(
                ctx.get(),
                ciphertext.data(),
                &len,
                plaintext.data(),
                static_cast<int>(plaintext.size())) != 1) {
            return common::Result<EncryptedNotePayload>::fail(
                common::ErrorCode::CryptoError, "AES-256-GCM encryption failed");
        }
        total_len += len;
    }

    int final_len = 0;
    std::array<std::uint8_t, 16> final_buf{};
    if (EVP_EncryptFinal_ex(ctx.get(), final_buf.data(), &final_len) != 1) {
        return common::Result<EncryptedNotePayload>::fail(
            common::ErrorCode::CryptoError, "AES-256-GCM encryption finalization failed");
    }
    if (final_len > 0) {
        ciphertext.insert(ciphertext.end(), final_buf.begin(), final_buf.begin() + final_len);
        total_len += final_len;
    }
    ciphertext.resize(static_cast<std::size_t>(total_len));

    std::vector<std::uint8_t> tag(kTagBytes, 0);
    if (EVP_CIPHER_CTX_ctrl(
            ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(kTagBytes), tag.data()) != 1) {
        return common::Result<EncryptedNotePayload>::fail(
            common::ErrorCode::CryptoError, "Failed to extract AES-256-GCM authentication tag");
    }

    EncryptedNotePayload payload;
    payload.ciphertext = std::move(ciphertext);
    payload.iv_nonce = std::move(nonce_res.value());
    payload.auth_tag = std::move(tag);
    return common::Result<EncryptedNotePayload>::ok(std::move(payload));
}

common::Result<std::vector<std::uint8_t>> AesGcmNoteCryptoEngine::decrypt_note(
    const EncryptedNotePayload& encrypted,
    const std::vector<std::uint8_t>& note_key,
    const std::vector<std::uint8_t>& associated_data) {
    if (note_key.size() != kKeyBytes) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::InvalidInput, "AES-256-GCM requires a 32-byte key");
    }
    if (encrypted.iv_nonce.size() != kNonceBytes) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError, "Invalid AES-256-GCM nonce length");
    }
    if (encrypted.auth_tag.size() != kTagBytes) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError, "Invalid AES-256-GCM authentication tag length");
    }
    if (encrypted.ciphertext.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        associated_data.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::InvalidInput, "Input payload exceeds OpenSSL EVP chunk limit");
    }

    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError, "Failed to allocate EVP_CIPHER_CTX");
    }

    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(
            ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kNonceBytes), nullptr) != 1 ||
        EVP_DecryptInit_ex(
            ctx.get(), nullptr, nullptr, note_key.data(), encrypted.iv_nonce.data()) != 1) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError, "Failed to initialize AES-256-GCM decryption");
    }

    int len = 0;
    if (!associated_data.empty()) {
        if (EVP_DecryptUpdate(
                ctx.get(),
                nullptr,
                &len,
                associated_data.data(),
                static_cast<int>(associated_data.size())) != 1) {
            return common::Result<std::vector<std::uint8_t>>::fail(
                common::ErrorCode::CryptoError, "Failed to supply AAD to AES-256-GCM");
        }
    }

    std::vector<std::uint8_t> plaintext(encrypted.ciphertext.size(), 0);
    int total_len = 0;
    if (!encrypted.ciphertext.empty()) {
        if (EVP_DecryptUpdate(
                ctx.get(),
                plaintext.data(),
                &len,
                encrypted.ciphertext.data(),
                static_cast<int>(encrypted.ciphertext.size())) != 1) {
            cleanse_bytes(plaintext);
            return common::Result<std::vector<std::uint8_t>>::fail(
                common::ErrorCode::CryptoError, "AES-256-GCM decryption update failed");
        }
        total_len += len;
    }

    std::vector<std::uint8_t> tag_copy = encrypted.auth_tag;
    if (EVP_CIPHER_CTX_ctrl(
            ctx.get(),
            EVP_CTRL_GCM_SET_TAG,
            static_cast<int>(tag_copy.size()),
            tag_copy.data()) != 1) {
        cleanse_bytes(plaintext);
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError, "Failed to set expected AES-256-GCM tag");
    }

    int final_len = 0;
    std::array<std::uint8_t, 16> final_buf{};
    if (EVP_DecryptFinal_ex(ctx.get(), final_buf.data(), &final_len) != 1) {
        cleanse_bytes(plaintext);
        OPENSSL_cleanse(final_buf.data(), final_buf.size());
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::CryptoError,
            "AES-256-GCM authentication failed (wrong key, tampered ciphertext, or AAD mismatch)");
    }

    if (final_len > 0) {
        plaintext.insert(plaintext.end(), final_buf.begin(), final_buf.begin() + final_len);
        total_len += final_len;
    }
    OPENSSL_cleanse(final_buf.data(), final_buf.size());
    plaintext.resize(static_cast<std::size_t>(total_len));
    return common::Result<std::vector<std::uint8_t>>::ok(std::move(plaintext));
}

common::Result<std::vector<std::uint8_t>> AesGcmNoteCryptoEngine::pack_encrypted_blob(
    const EncryptedNotePayload& payload) {
    if (payload.iv_nonce.size() != kNonceBytes || payload.auth_tag.size() != kTagBytes) {
        return common::Result<std::vector<std::uint8_t>>::fail(
            common::ErrorCode::InvalidInput,
            "EncryptedNotePayload must contain 12-byte nonce and 16-byte tag");
    }

    std::vector<std::uint8_t> blob;
    blob.reserve(kBlobHeaderBytes + payload.ciphertext.size());
    blob.insert(blob.end(), kBlobMagic.begin(), kBlobMagic.end());
    blob.push_back(kBlobVersion);
    blob.insert(blob.end(), payload.iv_nonce.begin(), payload.iv_nonce.end());
    blob.insert(blob.end(), payload.auth_tag.begin(), payload.auth_tag.end());
    blob.insert(blob.end(), payload.ciphertext.begin(), payload.ciphertext.end());
    return common::Result<std::vector<std::uint8_t>>::ok(std::move(blob));
}

common::Result<EncryptedNotePayload> AesGcmNoteCryptoEngine::unpack_encrypted_blob(
    const std::vector<std::uint8_t>& blob) {
    if (blob.size() < kBlobHeaderBytes) {
        return common::Result<EncryptedNotePayload>::fail(
            common::ErrorCode::CryptoError, "Encrypted blob is shorter than NSEC header");
    }
    if (std::memcmp(blob.data(), kBlobMagic.data(), kBlobMagic.size()) != 0) {
        return common::Result<EncryptedNotePayload>::fail(
            common::ErrorCode::CryptoError, "Invalid encrypted blob magic header (expected NSEC)");
    }
    if (blob[4] != kBlobVersion) {
        return common::Result<EncryptedNotePayload>::fail(
            common::ErrorCode::CryptoError, "Unsupported NSEC encrypted blob format version");
    }

    EncryptedNotePayload payload;
    const std::size_t nonce_offset = 5;
    const std::size_t tag_offset = nonce_offset + kNonceBytes;
    const std::size_t ct_offset = tag_offset + kTagBytes;

    payload.iv_nonce.assign(blob.begin() + static_cast<std::ptrdiff_t>(nonce_offset),
                            blob.begin() + static_cast<std::ptrdiff_t>(tag_offset));
    payload.auth_tag.assign(blob.begin() + static_cast<std::ptrdiff_t>(tag_offset),
                            blob.begin() + static_cast<std::ptrdiff_t>(ct_offset));
    payload.ciphertext.assign(blob.begin() + static_cast<std::ptrdiff_t>(ct_offset), blob.end());
    return common::Result<EncryptedNotePayload>::ok(std::move(payload));
}

}  // namespace noteshare::crypto
