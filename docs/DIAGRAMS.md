# Bộ sơ đồ Thiết kế & Luồng hoạt động — Lab02

Tài liệu này tổng hợp các sơ đồ thiết kế kiến trúc, phân cấp khóa, lược đồ cơ sở dữ liệu và sơ đồ luồng hoạt động (sequence diagram) phản ánh **đúng hiện trạng mã nguồn đã kiểm thử** tại `project_02_source/`, dùng để xuất hình ảnh chèn vào mục **2.5 (Sơ đồ thiết kế và luồng hoạt động)** của báo cáo [23120037-23120068-23120074-23120154.docx](../project_02_report/23120037-23120068-23120074-23120154.docx).

---

## 1. Kiến trúc tổng thể Client–Server & Ranh giới Zero-Knowledge

```mermaid
flowchart LR
    subgraph Client["Phía Client (note_cli — Vùng tin cậy cục bộ)"]
        CLI["CLI Commands\n(register, login, upload, download,\nfingerprint, share, share-logs, open, purge-shares)"]
        KDF["KeyManager\nPBKDF2-HMAC-SHA256 (210k)\n+ HKDF-SHA256 Split\n+ SHA-256 Fingerprint"]
        AES["AesGcmNoteCryptoEngine\nAES-256-GCM + NSEC v1\n(AAD = NSECv1:note_id)"]
        DH["DhSessionEngine\nEphemeral X25519 + HKDF-SHA256\n+ OPENSSL_cleanse"]
        SESS["SessionStore\n(JWT + Key Bundle JSON,\nKHÔNG lưu master_key)"]
        API["ApiClient (cpp-httplib)"]

        CLI --> KDF
        CLI --> AES
        CLI --> DH
        CLI --> SESS
        CLI --> API
    end

    subgraph Server["Phía Server (note_server — Không nhận plaintext/key rõ)"]
        HTTP["AppServer & Routes\n(/api/v1/auth, /users, /notes, /shares)"]
        AC["AccessControl\nJWT HS256 + Revocation\n+ Ownership Check"]
        AUTH["AuthService & PasswordHasher\nHMAC-SHA256(pepper) + PBKDF2\n+ Login Rate Limiting"]
        NOTES["NoteService & NoteRepository"]
        SHARES["ShareService & ShareRepository\n(Recipient, TTL, max_uses, Purge, Audit Logs)"]
        DB[("SQLite3 (WAL + FK Cascade)\nusers, revoked_tokens, notes,\nshare_links, share_access_logs")]
        BLOBS[("Thư mục blobs/\n<note_id>.bin (NSEC v1)")]

        HTTP --> AC
        HTTP --> AUTH
        HTTP --> NOTES
        HTTP --> SHARES
        AUTH --> DB
        AC --> DB
        NOTES --> DB
        NOTES --> BLOBS
        SHARES --> DB
        SHARES --> BLOBS
    end

    API -- "HTTP REST / JSON Envelope\n(auth_password, ciphertext, wrapped keys,\npublic keys, metadata)" --> HTTP
```

---

## 2. Phân cấp khóa mật mã & Định dạng tệp bản mã `NSEC` v1

```mermaid
flowchart TD
    PW["Mật khẩu gốc của người dùng\n(không rời khỏi Client)"] --> PBKDF["PBKDF2-HMAC-SHA256\n(client_kdf_salt 16B, 210.000 vòng)"]
    PBKDF --> MS["master_secret (32B)\n(xóa ngay sau HKDF)"]

    MS --> HKDF_A["HKDF-SHA256\ninfo = noteshare-v1:auth-key"]
    MS --> HKDF_M["HKDF-SHA256\ninfo = noteshare-v1:master-key"]

    HKDF_A --> AUTH_PW["auth_password = Base64URL(auth_key)\n(gửi lên Server để băm với pepper + PBKDF2)"]
    HKDF_M --> MK["master_key (32B)\n(chỉ tồn tại trong RAM Client)"]

    MK --> WRAP_DH["AES-256-GCM Wrap\nAAD = noteshare-v1:dh-priv:<user>"]
    DH_PRIV["dh_private_key (X25519, 32B)"] --> WRAP_DH
    WRAP_DH --> ENC_DH["encrypted_dh_private_key (60B)\n(lưu trên Server)"]

    NK["note_key ngẫu nhiên (32B / ghi chú)"] --> WRAP_OWN["AES-256-GCM Wrap với master_key\nAAD = noteshare-v1:owner-key:<note_id>"]
    MK --> WRAP_OWN
    WRAP_OWN --> OWN_WK["owner_wrapped_key (60B)\n(lưu trong bảng notes)"]

    NK --> ENC_NOTE["AES-256-GCM Mã hóa nội dung\nNonce 12B | Tag 16B | AAD = NSECv1:<note_id>"]
    ENC_NOTE --> NSEC["Định dạng nhị phân NSEC v1\n[Magic 'NSEC' 4B | Ver 0x01 1B | Nonce 12B | Tag 16B | Ciphertext N B]"]
```

---

## 3. Lược đồ cơ sở dữ liệu SQLite3 (`database.cpp`)

```mermaid
erDiagram
    users ||--o{ revoked_tokens : "has (ON DELETE CASCADE)"
    users ||--o{ notes : "owns (ON DELETE CASCADE)"
    users ||--o{ share_links : "creates (owner_user_id)"
    users ||--o{ share_links : "receives (recipient_user_id)"
    notes ||--o{ share_links : "shared via (ON DELETE CASCADE)"
    share_links ||--o{ share_access_logs : "audited by (ON DELETE CASCADE)"
    users ||--o{ share_access_logs : "accesses (accessor_user_id)"

    users {
        INTEGER user_id PK
        TEXT username UK "COLLATE NOCASE"
        BLOB password_hash "32B PBKDF2(HMAC(pepper, auth_pw))"
        BLOB password_salt "16B random"
        INTEGER kdf_iterations
        BLOB client_kdf_salt "16B random"
        INTEGER client_kdf_iterations "default 210000"
        BLOB dh_public_key "32B X25519"
        BLOB encrypted_dh_private_key "60B AES-GCM wrapped"
        INTEGER created_at "UTC Unix seconds"
    }

    revoked_tokens {
        TEXT jti PK
        INTEGER user_id FK
        INTEGER expires_at "UTC Unix seconds"
        INTEGER revoked_at "UTC Unix seconds"
    }

    notes {
        TEXT note_id PK "32 hex chars (128-bit)"
        INTEGER owner_user_id FK
        TEXT original_filename
        TEXT blob_path "blobs/<note_id>.bin"
        INTEGER file_size "plaintext bytes"
        BLOB owner_wrapped_key "60B AES-GCM wrapped"
        INTEGER created_at "UTC Unix seconds"
        INTEGER updated_at "UTC Unix seconds"
    }

    share_links {
        TEXT share_id PK "Base64URL (128-bit)"
        TEXT note_id FK
        INTEGER owner_user_id FK
        INTEGER recipient_user_id FK
        BLOB eph_public_key "32B ephemeral X25519"
        BLOB share_salt "16B HKDF salt"
        BLOB wrapped_note_key "60B AES-GCM wrapped"
        INTEGER expires_at "UTC Unix seconds"
        INTEGER revoked_at "nullable UTC Unix seconds"
        INTEGER max_uses "nullable positive limit"
        INTEGER access_count "atomic counter, default 0"
        INTEGER created_at "UTC Unix seconds"
    }

    share_access_logs {
        INTEGER log_id PK "AUTOINCREMENT"
        TEXT share_id FK
        INTEGER accessor_user_id FK
        TEXT accessor_username
        TEXT outcome "granted / denied_*"
        INTEGER accessed_at "UTC Unix seconds"
    }
```

---

## 4. Luồng Đăng ký & Đăng nhập tách khóa (AUTH + CRYPT-02)

```mermaid
sequenceDiagram
    actor User as Người dùng
    participant CLI as note_cli (Client)
    participant Server as note_server (Server)
    participant DB as SQLite3

    Note over User,DB: A. Đăng ký tài khoản
    User->>CLI: register --user alice (nhập mật khẩu ẩn)
    CLI->>CLI: Sinh client_kdf_salt (16B) & cặp khóa X25519
    CLI->>CLI: PBKDF2 + HKDF -> tách master_key & auth_password
    CLI->>CLI: Bọc dh_private_key bằng master_key (AES-256-GCM)
    CLI->>Server: POST /api/v1/auth/register (username, auth_password, key_bundle)
    Server->>Server: Sinh password_salt (16B), băm HMAC(pepper, auth_password) + PBKDF2
    Server->>DB: INSERT INTO users
    Server-->>CLI: 201 Created (user_id, username, created_at)
    CLI->>CLI: Xóa mật khẩu & master_key (OPENSSL_cleanse)

    Note over User,DB: B. Đăng nhập & cấp JWT
    User->>CLI: login --user alice (nhập mật khẩu ẩn)
    CLI->>Server: POST /api/v1/auth/kdf-params (username)
    Server-->>CLI: 200 OK (client_kdf_salt, iterations; hoặc pseudo-salt chống dò user)
    CLI->>CLI: PBKDF2 + HKDF -> tái tạo master_key & auth_password
    CLI->>Server: POST /api/v1/auth/login (username, auth_password)
    Server->>Server: Xác minh hash hằng thời gian (CRYPTO_memcmp) & ký JWT HS256
    Server-->>CLI: 200 OK (access_token, key_bundle)
    CLI->>CLI: Thử mở bọc encrypted_dh_private_key xác nhận khớp mật khẩu
    CLI->>CLI: Lưu session JSON (KHÔNG lưu master_key), xóa khóa trong RAM
```

---

## 5. Luồng Mã hóa, Tải lên & Tải xuống Ghi chú Cá nhân

```mermaid
sequenceDiagram
    actor Alice as Alice (Chủ sở hữu)
    participant CLI as note_cli (Client)
    participant Server as note_server (Server)
    participant Store as SQLite3 + blobs/

    Note over Alice,Store: A. Tải lên ghi chú mã hóa
    Alice->>CLI: upload --file note.pdf
    CLI->>CLI: Dẫn xuất lại master_key từ mật khẩu + client_kdf_salt
    CLI->>CLI: Sinh note_id (128-bit) & note_key ngẫu nhiên (32B)
    CLI->>CLI: Mã hóa file bằng AES-256-GCM (AAD = NSECv1:<note_id>) -> gói NSEC v1
    CLI->>CLI: Bọc note_key bằng master_key -> owner_wrapped_key (60B), xóa note_key
    CLI->>Server: POST /api/v1/notes (Bearer JWT, metadata, owner_wrapped_key, encrypted_blob)
    Server->>Server: Xác thực JWT & kiểm tra định dạng
    Server->>Store: Ghi blobs/<note_id>.bin & INSERT INTO notes
    Server-->>CLI: 201 Created (NoteSummary)

    Note over Alice,Store: B. Tải xuống & giải mã ghi chú
    Alice->>CLI: download --note <note_id> --out out.pdf
    CLI->>Server: GET /api/v1/notes/<note_id> (Bearer JWT)
    Server->>Server: Xác thực JWT & kiểm tra owner_user_id == jwt.uid (403 nếu khác)
    Server->>Store: Đọc metadata & blobs/<note_id>.bin
    Server-->>CLI: 200 OK (owner_wrapped_key, encrypted_blob)
    CLI->>CLI: Mở bọc owner_wrapped_key -> note_key; giải mã & xác thực GCM tag
    alt Tag hợp lệ
        CLI->>CLI: Ghi file nguyên tử (.tmp -> rename) & xóa khóa (OPENSSL_cleanse)
        CLI-->>Alice: [OK] Decrypted note
    else Sai khóa / Bản mã bị sửa / Sai AAD
        CLI->>CLI: Xóa buffer tạm, KHÔNG ghi file đầu ra
        CLI-->>Alice: [ERROR] CRYPTO_ERROR
    end
```

---

## 6. Luồng Chia sẻ Đầu-cuối (X25519 + Fingerprint) & Kiểm soát Thời hạn / Số lượt

```mermaid
sequenceDiagram
    actor Alice as Alice (Người gửi)
    participant CLI_A as note_cli (Alice)
    participant Server as note_server (Server)
    participant CLI_B as note_cli (Bob)
    actor Bob as Bob (Người nhận)

    Note over Alice,Bob: Bước 0 (Tùy chọn chống MITM): Đối chiếu Fingerprint ngoài băng
    Bob->>CLI_B: fingerprint (hoặc whoami)
    CLI_B-->>Bob: SHA-256("noteshare-v1:x25519-pub:" || dh_pub_Bob)
    Bob-->>Alice: Gửi fingerprint qua kênh tin cậy

    Note over Alice,Server: Bước 1: Tạo URL chia sẻ tạm thời (Alice có thể offline sau bước này)
    Alice->>CLI_A: share --note <id> --to bob --ttl 300 --max-uses 1 --expect-fingerprint <fp>
    CLI_A->>Server: GET /api/v1/notes/<id> & GET /api/v1/users/bob/public-key
    Server-->>CLI_A: owner_wrapped_key & dh_pub_Bob
    CLI_A->>CLI_A: Kiểm tra SHA-256 fingerprint bằng CRYPTO_memcmp (chặn ngay nếu sai)
    CLI_A->>CLI_A: Mở bọc note_key; sinh ephemeral X25519 (eph_priv_A, eph_pub_A)
    CLI_A->>CLI_A: shared_secret = X25519(eph_priv_A, dh_pub_Bob) (chặn all-zero)
    CLI_A->>CLI_A: session_key = HKDF-SHA256(shared_secret, share_salt, context)
    CLI_A->>CLI_A: wrapped_note_key = AES-256-GCM(session_key, note_key, context)
    CLI_A->>CLI_A: Hủy eph_priv_A, shared_secret, session_key, note_key (OPENSSL_cleanse)
    CLI_A->>Server: POST /api/v1/shares (note_id, bob, eph_pub_A, salt, wrapped_key, expires_at, max_uses)
    Server-->>CLI_A: 201 Created (share_url = /api/v1/shares/<share_id>)
    Alice-->>Bob: Gửi share_url (Alice có thể logout ngay)

    Note over Server,Bob: Bước 2: Người nhận mở URL & Server thực thi quy tắc truy cập
    Bob->>CLI_B: open --url <share_url> --out received.pdf
    CLI_B->>Server: GET /api/v1/shares/<share_id> (Bearer JWT của Bob)
    Server->>Server: Kiểm tra JWT -> Đúng người nhận (403) -> Chưa thu hồi (410)\n-> now < expires_at (410) -> access_count < max_uses (410)\n-> UPDATE nguyên tử access_count = access_count + 1
    Server-->>CLI_B: 200 OK (eph_pub_A, share_salt, wrapped_note_key, encrypted_blob)
    CLI_B->>CLI_B: Mở bọc dh_priv_Bob -> X25519(dh_priv_Bob, eph_pub_A) -> HKDF -> session_key
    CLI_B->>CLI_B: Mở wrapped_note_key -> giải mã NSEC v1 -> ghi file nguyên tử
    CLI_B->>CLI_B: Hủy dh_priv_Bob, shared_secret, session_key, note_key (OPENSSL_cleanse)

    Note over Alice,Server: Bước 3: Thu hồi hoặc dọn liên kết không còn hiệu lực
    Alice->>CLI_A: unshare --share <id>  /  purge-shares
    CLI_A->>Server: DELETE /api/v1/shares/<id>  /  POST /api/v1/shares/purge
    Server-->>CLI_A: 200 OK (revoked_at / purged_count)
```
