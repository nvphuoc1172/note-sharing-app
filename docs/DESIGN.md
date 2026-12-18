# Thiết kế kỹ thuật Lab 02 — Ứng dụng chia sẻ ghi chú bảo mật (CLI)

Tài liệu này ghi nhận các quyết định thiết kế ban đầu (Ngày 1 theo [KE_HOACH_LAB02.md](KE_HOACH_LAB02.md)) làm hợp đồng chung cho 4 thành viên khi triển khai `project_02_source/` và `project_02_test/`. Các chi tiết chưa chốt được đánh dấu rõ `[CHƯA CHỐT]` để nhóm xác nhận trước khi cài đặt phần liên quan.

**Đối chiếu ngày 04/12/2026:** đây là thiết kế mục tiêu; không phải mọi thành phần bên dưới đã được triển khai. Source hiện có AUTH và khung ứng dụng; các khác biệt về API, schema, khóa và công cụ được ghi tại [STATUS.md](STATUS.md). Không tự coi thiết kế hoặc tên người trong comment cũ là bằng chứng hoàn thành/phân công hiện hành.

---

## 1. Phạm vi, Ngôn ngữ & Toolchain (Đã chốt)

| Hạng mục | Quyết định | Ghi chú |
| --- | --- | --- |
| Ngôn ngữ | **C++17** | Chuẩn hóa trên toàn bộ `project_02_source/` và `project_02_test/`. |
| Giao diện | **CLI** (subcommand) | Hai file thực thi: `note_server.exe` và `note_cli.exe`. |
| Hệ điều hành demo chính | **Windows** | Chạy trên cùng máy (`127.0.0.1`) hoặc mạng nội bộ (LAN). |
| Toolchain cài đặt | **MSYS2 (UCRT64)** | Đã xác minh trên máy: GCC `16.2.0`, CMake `4.5.1`, Ninja `1.13.2`, OpenSSL `4.1.1` (tương thích `>= 3.0.0`). |
| Thư viện mật mã | **OpenSSL >= 3.0** | Đã xác minh trên OpenSSL `4.1.1` cho AES-256-GCM, PBKDF2, HMAC/JWT, X25519, HKDF-SHA256, CSPRNG (`RAND_bytes`) và xóa bộ nhớ (`OPENSSL_cleanse`). |
| Mạng Client–Server | **`cpp-httplib`** (header-only) | HTTP/REST qua Winsock2; phù hợp trực tiếp với URL tạm thời. |
| Định dạng dữ liệu API | **`nlohmann/json`** (header-only) | Trao đổi JSON và metadata. |
| Lưu trữ phía server | **SQLite3** (amalgamation) + thư mục `blobs/` | SQLite lưu metadata (`users`, `notes`, `shares`); file nhị phân mã hóa lưu tại `blobs/<note_id>.bin`. |
| Kiểm thử hiện có | **Bộ chạy test C++ nội bộ** (`project_02_test/test_framework.hpp`) + **CTest** | Source hiện dùng bộ chạy nội bộ, thay cho phương án doctest ban đầu. |

---

## 2. Kiến trúc tổng thể & Phân tách trách nhiệm

Hệ thống gồm hai thành phần độc lập giao tiếp qua HTTP/REST:

- **`note_server.exe` (Server):**
    - Quản lý tài khoản, xác thực đăng nhập, cấp và kiểm tra JWT.
    - Lưu trữ bản mã ghi chú (`blobs/`) và metadata trong SQLite.
    - Kiểm tra quyền sở hữu khi liệt kê, tải, chia sẻ, thu hồi, xóa ghi chú.
    - Lưu public key DH của người dùng, tạo/kiểm tra/thu hồi URL chia sẻ tạm thời theo thời gian UTC.
    - **Nguyên tắc zero-knowledge:** Server không bao giờ nhận nội dung rõ của ghi chú, `master_key`, `note_key` rõ hay `private_key` rõ.
- **`note_client.exe` (Client CLI):**
    - Mã hóa và giải mã ghi chú bằng AES-256-GCM trước khi tải lên / sau khi tải về.
    - Dẫn xuất `master_key` (KEK) tại client từ mật khẩu; bọc/mở bọc `note_key` và `private_key` DH.
    - Thực hiện trao đổi khóa Diffie–Hellman tạm thời (ephemeral DH) khi chia sẻ và giải mã ghi chú được chia sẻ; xóa khóa phiên khỏi bộ nhớ sau khi sử dụng.

---

## 3. Thiết kế Xác thực & Phiên làm việc (`AUTH`)

### 3.1. Đăng ký & Lưu trữ mật khẩu
- Client gửi `username` và mật khẩu xác thực (`auth_password`) tới server khi đăng ký/đăng nhập.
    - *Lưu ý tách khóa:* `master_key` dùng để bọc khóa ghi chú được dẫn xuất ở client với `kdf_salt` và ngữ cảnh tách biệt với mật khẩu xác thực, đảm bảo server không thể tự tái tạo `master_key`.
- Trên server:
    - Sinh `password_salt` ngẫu nhiên 16 byte cho mỗi người dùng (`RAND_bytes`).
    - Kết hợp với `server_pepper` (đọc từ biến môi trường / file cấu hình cục bộ, không commit vào Git).
    - Source AUTH hiện dùng **PBKDF2-HMAC-SHA256**, mặc định **210.000 vòng**, sau bước HMAC với server pepper. Đây là ghi nhận từ `PasswordHasher`; chưa xác định thay cho KDF của `master_key` phía client.
    - So sánh hash bằng hàm thời gian hằng (`CRYPTO_memcmp`).

### 3.2. Token phiên (JWT)
- Sử dụng **JWT ký bằng HS256 (`HMAC-SHA256`)** với khóa bí mật cấu hình ở server.
- Payload tối thiểu: `sub` (`user_id`), `username`, `iat` (Unix epoch UTC), `exp` (Unix epoch UTC).
- Header HTTP: `Authorization: Bearer <token>`.
- Mọi endpoint bảo vệ phải xác minh chữ ký JWT, kiểm tra `now_utc < exp` và kiểm tra quyền sở hữu tài nguyên.

---

## 4. Thiết kế Mã hóa & Quản lý khóa (`CRYPT`)

### 4.1. Mã hóa ghi chú (Client-side AES)
- **Thuật toán:** **AES-256-GCM** (AEAD — bảo đảm đồng thời tính bí mật và tính toàn vẹn).
- **Khóa từng ghi chú:** Mỗi ghi chú sinh một `note_key` ngẫu nhiên 32 byte (`RAND_bytes`).
- **Nonce/IV:** 12 byte (96-bit) sinh mới ngẫu nhiên cho mỗi lần mã hóa. Không tái sử dụng cặp `(key, nonce)`.
- **Auth Tag:** 16 byte (128-bit). Giải mã thất bại phải báo lỗi và không ghi ra file đích.
- **AAD (Additional Authenticated Data):** Gắn `note_id` (và phiên bản định dạng) vào AAD để phát hiện tráo đổi bản mã giữa các ghi chú.

### 4.2. Định dạng file bản mã nhị phân (`.bin`)
```text
+---------------+-------------+------------+------------+---------------------+
| Magic (4 B)   | Version (1B)| Nonce (12B)| Tag (16 B) | Ciphertext (N B)    |
| "NSEC"        | 0x01        | AES-GCM IV | GCM Tag    | Encrypted file data |
+---------------+-------------+------------+------------+---------------------+
```

### 4.3. Quản lý & Bảo vệ khóa cá nhân
- Khi đăng ký, client sinh `kdf_salt` (16 byte) và dẫn xuất `master_key` (32 byte) từ mật khẩu người dùng.
- Với mỗi ghi chú mới:
    - Sinh `note_key` (32 byte) → mã hóa file ghi chú bằng `AES-256-GCM(note_key, ...)`.
    - Bọc `note_key` bằng `master_key` → `owner_wrapped_key` (gồm nonce 12B + tag 16B + ciphertext 32B) và gửi kèm metadata lên server.
- Với cặp khóa DH dài hạn của người dùng:
    - `dh_public_key` lưu công khai trên server để người khác lấy khi chia sẻ.
    - `dh_private_key` được bọc bằng `master_key` (`encrypted_dh_private_key`) trước khi lưu.
- **Khôi phục khi đăng nhập lại / trên máy khác:** Client lấy `kdf_salt`, `encrypted_dh_private_key` và `owner_wrapped_key` từ server, dẫn xuất lại `master_key` từ mật khẩu để mở khóa.
- **Giới hạn đã biết:** Nếu người dùng quên mật khẩu, không có cơ chế khôi phục khóa (đúng đặc tính client-side encryption).

---

## 5. Thiết kế Chia sẻ đầu cuối (DH) & URL tạm thời (`SHARE`)

### 5.1. Kịch bản chia sẻ (Đã chốt)
- Người nhận phải có tài khoản và đăng nhập vào hệ thống; **không yêu cầu người gửi và người nhận online cùng lúc**.
- Thuật toán DH trong OpenSSL: **X25519 (ECDH trên Curve25519, RFC 7748)** — khóa thô cố định 32 byte, thời gian hằng, loại trừ bí mật chia sẻ toàn 0 (`all-zero`).

### 5.2. Luồng trao đổi khóa phiên & Tạo URL tạm thời
1. **Alice (người gửi)** đăng nhập, mở bọc `note_key` của ghi chú cần chia sẻ.
2. Alice gọi server lấy `dh_public_key` của **Bob (người nhận)**.
3. Alice sinh cặp khóa **ephemeral DH** dùng một lần `(eph_priv_A, eph_pub_A)`.
4. Alice tính `shared_secret = DH(eph_priv_A, dh_pub_Bob)` và dẫn xuất `session_key = HKDF-SHA256(shared_secret, salt=share_salt, info="note-share-v1")`.
5. Alice bọc `note_key` bằng `AES-256-GCM(session_key, ...)` → `wrapped_note_key`.
6. Alice **hủy ngay `eph_priv_A`, `shared_secret`, `session_key` và `note_key`** trong bộ nhớ bằng `OPENSSL_cleanse`.
7. Alice gửi yêu cầu tạo chia sẻ lên server gồm: `note_id`, `recipient_username`, `eph_pub_A`, `share_salt`, `wrapped_note_key`, `expires_at` (Unix epoch seconds, UTC).
8. Server kiểm tra quyền sở hữu `note_id`, sinh `share_id` ngẫu nhiên (URL-safe, ít nhất 128-bit entropy), lưu bản ghi chia sẻ vào SQLite và trả về **URL tạm thời**:
   `http://<host>:<port>/api/shares/<share_id>`.

### 5.3. Luồng truy cập URL, kiểm soát thời gian & hủy khóa phiên
1. **Bob (người nhận)** đăng nhập và dùng lệnh CLI mở URL `http://<host>:<port>/api/shares/<share_id>`.
2. Server xác thực JWT của Bob và kiểm tra tại thời điểm hiện tại (`now_utc`):
    - `share_id` tồn tại.
    - Ghi chú gốc chưa bị xóa.
    - Liên kết chưa bị thu hồi (`revoked_at IS NULL`).
    - Đúng người nhận (`share.recipient_id == jwt.sub`).
    - Còn hạn: **`now_utc < expires_at`** (tại `now_utc >= expires_at` trả lỗi `410 Gone`).
3. Nếu hợp lệ, server trả metadata chia sẻ (`eph_pub_A`, `share_salt`, `wrapped_note_key`, tên file gốc) cùng bản mã ghi chú.
4. Client của Bob mở bọc `dh_priv_Bob`, tính `shared_secret = DH(dh_priv_Bob, eph_pub_A)`, dẫn xuất `session_key = HKDF-SHA256(...)`, giải mã `wrapped_note_key` lấy `note_key`, rồi giải mã bản mã ghi chú ra file đích.
5. Client của Bob **xóa ngay `shared_secret`, `session_key` và `note_key`** khỏi bộ nhớ (`OPENSSL_cleanse`).

### 5.4. Quy tắc hết hạn, thu hồi, xóa ghi chú & restart
- **Múi giờ:** Mọi mốc thời gian (`created_at`, `expires_at`, `revoked_at`) đều dùng **Unix epoch seconds (UTC, `int64_t`)**.
- **Thu hồi (`unshare`):** Chỉ chủ sở hữu ghi chú được thu hồi; server cập nhật `revoked_at = now_utc`. Mọi lần truy cập sau bị từ chối (`403`/`410`).
- **Xóa ghi chú (`delete`):** Chỉ chủ sở hữu được xóa; server xóa file `blobs/<note_id>.bin` và xóa/vô hiệu hóa toàn bộ bản ghi `shares` thuộc `note_id` đó (cascade).
- **Restart server:** Trạng thái người dùng, ghi chú và liên kết chia sẻ (kể cả `expires_at`, `revoked_at`) lưu bền vững trong SQLite nên liên kết hết hạn/đã thu hồi không bao giờ có hiệu lực lại sau khi khởi động lại.

---

## 6. Giao thức REST API & Lược đồ dữ liệu (`APP`)

### 6.1. Danh sách Endpoint dự kiến
| Nhóm | Method & Path | Xác thực | Mô tả |
| --- | --- | --- | --- |
| Auth | `POST /api/auth/register` | Không | Đăng ký tài khoản (`username`, `auth_password`, `kdf_salt`, `dh_public_key`, `encrypted_dh_private_key`). |
| Auth | `POST /api/auth/login` | Không | Đăng nhập, trả về `token` (JWT) + `kdf_salt` + `encrypted_dh_private_key`. |
| Users | `GET /api/users/:username/public-key` | JWT | Lấy `dh_public_key` của người nhận để tạo chia sẻ DH. |
| Notes | `POST /api/notes` | JWT | Tải lên bản mã ghi chú + metadata (`original_filename`, `owner_wrapped_key`). |
| Notes | `GET /api/notes` | JWT | Liệt kê ghi chú của người dùng hiện tại. |
| Notes | `GET /api/notes/:note_id` | JWT | Tải bản mã và `owner_wrapped_key` (chỉ chủ sở hữu). |
| Notes | `DELETE /api/notes/:note_id` | JWT | Xóa ghi chú và vô hiệu hóa mọi share link liên quan (chỉ chủ sở hữu). |
| Shares | `POST /api/shares` | JWT | Tạo URL chia sẻ tạm thời (chỉ chủ sở hữu ghi chú). |
| Shares | `GET /api/shares` | JWT | Liệt kê các share link do người dùng hiện tại tạo. |
| Shares | `GET /api/shares/:share_id` | JWT | Truy cập URL chia sẻ tạm thời (kiểm tra hết hạn, thu hồi và đúng người nhận). |
| Shares | `DELETE /api/shares/:share_id` | JWT | Hủy chia sẻ / thu hồi link (chỉ chủ sở hữu ghi chú). |

### 6.2. Lược đồ bảng SQLite tối thiểu
- `users(id, username UNIQUE, password_hash, password_salt, kdf_salt, dh_public_key, encrypted_dh_private_key, created_at)`
- `notes(id, owner_id FK, original_filename, blob_path, file_size, owner_wrapped_key, created_at)`
- `shares(share_id PK, note_id FK ON DELETE CASCADE, owner_id FK, recipient_id FK, eph_public_key, share_salt, wrapped_note_key, expires_at, revoked_at, created_at)`

### 6.3. Cấu trúc lệnh CLI dự kiến (`note_client.exe`)
```text
note_client register --server <url> --user <name>
note_client login    --server <url> --user <name>
note_client logout
note_client upload   --file <path>
note_client list
note_client download --note <note_id> --out <path>
note_client delete   --note <note_id>
note_client share    --note <note_id> --to <username> --ttl <seconds>
note_client shares
note_client unshare  --share <share_id>
note_client open     --url <share_url> --out <path>
```

---

## 7. Các quyết định kỹ thuật đã chốt khi triển khai
1. **Thuật toán DH (`SHARE-01`):** dùng **X25519** (`EVP_PKEY_X25519`, khóa thô 32 byte, RFC 7748) kết hợp `HKDF-SHA256` (`info = "noteshare-v1:share:<note_id>:<canonical_recipient>"`) và `AES-256-GCM` bọc `note_key`.
2. **Tách `master_key` và mật khẩu xác thực phía client (`CRYPT-02`):** client chạy `master_secret = PBKDF2-HMAC-SHA256(raw_password, kdf_salt, 210000, 32)` rồi tách qua `HKDF-SHA256` thành hai khóa độc lập 32 byte: `master_key` (`info = "noteshare-v1:master-key"`, không bao giờ rời client) và `auth_key` (`info = "noteshare-v1:auth-key"`, mã hóa Base64URL gửi lên server để băm lại bằng server pepper + PBKDF2). Pre-login dùng `POST /api/v1/auth/kdf-params` (trả pseudo-salt tất định theo `server_pepper` cho tài khoản không tồn tại để chống dò username).
3. **Hợp đồng API, lưu trữ và binary:** thống nhất tiền tố `/api/v1/...`, hai file thực thi `note_server` và `note_cli`, và lưu bản mã định dạng `NSEC` v1 ra thư mục `blobs/<note_id>.bin` kết hợp metadata trong SQLite3 (`users`, `revoked_tokens`, `notes`, `share_links`).
4. **Phiên bản công cụ đã xác minh thực tế:** GCC `16.2.0` (MSYS2 UCRT64), CMake `4.5.1`, Ninja `1.13.2`, OpenSSL `4.1.1`, SQLite `3.47.2`, `cpp-httplib 0.18.3`, `nlohmann/json 3.11.3`.
