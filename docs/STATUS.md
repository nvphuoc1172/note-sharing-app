# Hiện trạng triển khai Lab02 & Đối chiếu yêu cầu đề bài

Ngày cập nhật: **20/12/2026**, múi giờ Asia/Bangkok. Mốc commit gần nhất trên `main`: `1600a91` (kèm thay đổi đang chuẩn bị commit của phiên 20/12 cho Nhóm 1 & Nhóm 3).

---

## 1. Lịch sử đóng góp đã ghi nhận trong Git (tới `1600a91`)

| Commit | Ngày | Tác giả Git | Nội dung chính |
| --- | --- | --- | --- |
| `c0ae847`, `4a4bc93` | 29/11/2026 | Nguyễn Văn Phước | Khởi tạo repository, cấu trúc bài nộp, đề bài, kế hoạch và khung báo cáo. |
| `706d8de` | 04/12/2026 | `chauvsnhat` (Nhật) | CMake C++17, thư viện nhúng, module AUTH, server/CLI nền, SQLite và 20 test AUTH. |
| `36e6cf0`, `f279fde`, `7c1ebbf` | 04/12/2026 | Nguyễn Văn Phước | Cập nhật `.gitignore`, `AGENTS.md`, `DESIGN.md`, `DH_KEY_STORAGE.md`, giữ nhật ký local. |
| `5ed7056` | 18/12/2026 | `chauvsnhat` (Nhật) | Triển khai AES-256-GCM/`NSEC` v1, tách khóa client, Notes CRUD (`blobs/`), X25519 DH, URL chia sẻ và 18 test crypto/E2E (tổng 38 test). |
| `46bcbce`, `ec21e32`, `88e0ee7` | 18/12/2026 | Nguyễn Văn Phước | Merge `5ed7056` vào `main`, tổ chức lại kế hoạch 12 ngày theo yêu cầu đề bài. |
| `1600a91` | 19/12/2026 | `ngthkhanhha` (Hà) | Thêm bản nháp báo cáo Markdown tạm `project_02_report/BAO_CAO_LAB02_TAM.md` (tự xác minh 38/38 PASS trên GCC 13.1.0 / OpenSSL 3.1.0). |
| *(Đang chuẩn bị stage — 20/12)* | 20/12/2026 | Nguyễn Văn Phước | Bổ sung xác minh SHA-256 fingerprint khóa công khai `X25519` chống MITM, giới hạn số lượt truy cập `--max-uses` (đếm nguyên tử), API/CLI dọn link `purge-shares`, ẩn mật khẩu nhập tương tác CLI, +5 test mới (tổng **43/43 PASS**), bộ sơ đồ [DIAGRAMS.md](DIAGRAMS.md) và đồng bộ tài liệu. |

---

## 2. Bảng đối chiếu 1–1 yêu cầu [Lab02.pdf](Lab02.pdf) với hiện trạng xác minh

| Yêu cầu trong đề `Lab02.pdf` | Triển khai thực tế trong `project_02_source/` | Bằng chứng kiểm thử (44 ca; 44/44 PASS lần chạy gần nhất) | Trạng thái |
| --- | --- | --- | --- |
| **Ngôn ngữ C++/Rust/Go & thư viện chuẩn** | C++17, OpenSSL 4.1.1 (`libcrypto`), SQLite 3.47.2, `cpp-httplib` 0.18.3, `nlohmann/json` 3.11.3. | Build Release 0 cảnh báo (`-Wall -Wextra -Wpedantic`) trên GCC 16.2.0 / CMake 4.5.2 / Ninja 1.13.2. | Đã xác minh |
| **1. Xác thực người dùng & phiên JWT** | Đăng ký/đăng nhập, `HMAC-SHA256(pepper)` + `PBKDF2-HMAC-SHA256` (210k vòng) + random salt 16B, so sánh `CRYPTO_memcmp`, JWT `HS256`, thu hồi `jti` khi logout. | `auth_unit_tests` (14/14) + `auth_integration_tests` (6/6). | Đã xác minh |
| **2. Mã hóa phía client (AES) & khóa riêng từng ghi chú** | `AES-256-GCM` (AEAD) với `note_key` ngẫu nhiên 32B/ghi chú, nonce 12B, tag 16B, AAD gắn `note_id`, gói `NSEC` v1; `master_key` tách bằng `PBKDF2 + HKDF` không rời client. | `crypto_unit_tests` (ca 1–7) + `e2e_integration_tests` (ca 1–2, kiểm tra đĩa không chứa plaintext) + demo CLI. | Đã xác minh |
| **3. Mã hóa đầu-cuối (DH) & hủy khóa phiên** | Ephemeral `X25519` + `HKDF-SHA256` dẫn xuất khóa phiên bọc `note_key`, hủy khóa bằng `OPENSSL_cleanse`; bổ sung SHA-256 fingerprint khóa công khai (`--expect-fingerprint`) chống server tráo khóa. | `crypto_unit_tests` (ca 8–12) + `e2e_integration_tests` (ca 4, 5, 9) + demo CLI 3 user (`alice`, `bob`, `eve`). | Đã xác minh *(cần xác nhận X25519 với giảng viên nếu cần)* |
| **4. Điều khiển chương trình (liệt kê, hủy chia sẻ, xóa)** | CLI `note_cli`: `upload`, `list`, `download`, `delete`, `fingerprint`, `share`, `shares`, `unshare`, `purge-shares`, `open`; ẩn mật khẩu nhập tương tác. | `e2e_integration_tests` (ca 1, 3, 7, 11) + demo CLI thực tế. | Đã xác minh |
| **5. URL tạm thời & kiểm soát truy cập theo metadata** | URL `/api/v1/shares/<share_id>` kiểm tra đúng người nhận (`403`), thu hồi (`410`), hết hạn `now >= expires_at` (`410`), giới hạn số lượt `--max-uses` nguyên tử (`410`), dọn link `POST /api/v1/shares/purge`, bền vững qua restart. | `e2e_integration_tests` (ca 5–11) + demo CLI (gồm hết hạn theo đồng hồ thực `TTL=2s`, `--max-uses 1`, restart server). | Đã xác minh |
| **6. Bộ kiểm thử (`project_02_test/`)** | 4 suite CTest (44 test cases) phủ đủ 4 nhóm yêu cầu của đề, gồm test tranh chấp đồng thời `max_uses`. | `ctest --test-dir build --output-on-failure -V`: **4/4 suite, 44/44 PASS (4.79s; GCC 13.1.0 / CMake 3.31.6 / OpenSSL 3.1.0)**. | Đã xác minh |
| **7. Báo cáo PDF (`project_02_report/*.pdf`) & sơ đồ** | Có báo cáo Markdown của Hà [BAO_CAO_HA.md](BAO_CAO_HA.md) và bộ 6 sơ đồ [DIAGRAMS.md](DIAGRAMS.md); file chính thức [23120037-23120068-23120074-23120154.docx](../project_02_report/23120037-23120068-23120074-23120154.docx) do leader hoàn thiện, hiện chưa xuất PDF. | Chưa xuất PDF cuối; mục 10 (đóng góp thành viên) chưa chốt. | **Chưa hoàn tất** |
| **8. Đóng gói ZIP (`23120037-23120068-23120074-23120154.zip`)** | Bố cục 3 thư mục đã sẵn sàng; cần dọn bản nháp tạm `BAO_CAO_LAB02_TAM.md` khỏi `project_02_report/` trước khi nén và kiểm thử giải nén sạch. | Chưa kiểm thử gói ZIP sạch. | **Chưa hoàn tất** |

---

## 3. Các điểm còn mở / việc cần hoàn thiện trước 29/12

1. **Hoàn thiện báo cáo DOCX → PDF:** Phước (leader) ghép nội dung đã xác minh, các sơ đồ từ [DIAGRAMS.md](DIAGRAMS.md), số liệu test `44/44 PASS`, thống nhất bảng phiên bản công cụ và chốt Mục 10 cùng cả nhóm; xuất PDF và dọn bản nháp tạm trước khi đóng gói. Hà phụ trách một file báo cáo Markdown [BAO_CAO_HA.md](BAO_CAO_HA.md) ghi bản nháp và kết quả kiểm tra chéo.
2. **Chốt quyết định thiết kế mở:** xác nhận trong nhóm việc giữ cơ chế tách khóa `PBKDF2 + HKDF` hiện tại (ghi rõ giới hạn so với đề xuất `scrypt`/mật khẩu mở kho riêng ở [DH_KEY_STORAGE.md](DH_KEY_STORAGE.md)) và xác nhận `X25519` đáp ứng yêu cầu DH.
3. **Kiểm tra chéo & đóng gói sạch (26–29/12):** Phong kiểm tra thủ công/ca biên CRUD, demo LAN (nếu cần), đóng gói ZIP và thử giải nén build/chạy lại trên thư mục mới; cả nhóm rà soát không để sót dữ liệu nhạy cảm hay binary tạm.
