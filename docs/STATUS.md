# Hiện trạng triển khai Lab02 & Đối chiếu yêu cầu đề bài

Ngày cập nhật: **26/12/2026**, múi giờ Asia/Bangkok. Mốc commit nền trước tích hợp: `da65726`.

---

## 1. Lịch sử đóng góp đã ghi nhận trong Git (tới `da65726` + bản tối ưu tích hợp 26/12)

| Commit | Ngày | Tác giả Git | Nội dung chính |
| --- | --- | --- | --- |
| `c0ae847`, `4a4bc93` | 29/11/2026 | Nguyễn Văn Phước | Khởi tạo repository, cấu trúc bài nộp, đề bài, kế hoạch và khung báo cáo. |
| `706d8de` | 04/12/2026 | `chauvsnhat` (Nhật) | CMake C++17, thư viện nhúng, module AUTH, server/CLI nền, SQLite và 20 test AUTH. |
| `36e6cf0`, `f279fde`, `7c1ebbf` | 04/12/2026 | Nguyễn Văn Phước | Cập nhật `.gitignore`, `AGENTS.md`, `DESIGN.md`, `DH_KEY_STORAGE.md`, giữ nhật ký local. |
| `5ed7056` | 18/12/2026 | `chauvsnhat` (Nhật) | Triển khai AES-256-GCM/`NSEC` v1, tách khóa client, Notes CRUD (`blobs/`), X25519 DH, URL chia sẻ và 18 test crypto/E2E (tổng 38 test). |
| `46bcbce`, `ec21e32`, `88e0ee7` | 18/12/2026 | Nguyễn Văn Phước | Merge `5ed7056` vào `main`, tổ chức lại kế hoạch 12 ngày theo yêu cầu đề bài. |
| `1600a91` | 19/12/2026 | `ngthkhanhha` (Hà) | Thêm bản nháp báo cáo Markdown tạm `project_02_report/BAO_CAO_LAB02_TAM.md` (tự xác minh 38/38 PASS trên GCC 13.1.0 / OpenSSL 3.1.0). |
| `72134eb` | 20/12/2026 | Nguyễn Văn Phước | Bổ sung xác minh SHA-256 fingerprint khóa công khai `X25519` chống MITM, giới hạn số lượt truy cập `--max-uses` (đếm nguyên tử), API/CLI dọn link `purge-shares`, ẩn mật khẩu nhập tương tác CLI, +5 test mới (tổng 43/43 PASS), bộ sơ đồ [DIAGRAMS.md](DIAGRAMS.md) và đồng bộ tài liệu. |
| `f15518d` | 20/12/2026 | `ngthkhanhha` (Hà) | Bổ sung bí danh CLI `health` (tương đương `ping`), test tranh chấp đồng thời `max_uses` (+1 test E2E, tổng 44/44 PASS) và chuyển bản nháp báo cáo từ `project_02_report/` sang [BAO_CAO_HA.md](BAO_CAO_HA.md). |
| `f8ed6fa` | 21/12/2026 | `phongthanh1412` (Phong) | Bổ sung giới hạn đăng nhập sai (khóa tạm 60s sau 5 lần sai/300s), bảng `share_access_logs`, endpoint `GET /api/v1/shares/<share_id>/logs`, lệnh CLI `share-logs` và +2 test mới (tổng **46/46 PASS**). |
| `da65726` | 22/12/2026 | Nguyễn Văn Phước | Cập nhật `README.md`, hoàn thiện báo cáo DOCX và xuất báo cáo PDF trong `project_02_report/`. |
| *(26/12/2026)* | 26/12/2026 | `chauvsnhat` (Nhật) | Tối ưu truyền tải nhị phân `application/octet-stream` (`-25.01%` băng thông, `-70.42%` độ trễ), endpoint lấy khóa nhẹ `/notes/<id>/key` (`-99.98%` dữ liệu khi share), ghi chú tự hủy `upload --ttl` xóa vật lý `.bin` + SQLite, hộp thư `received`, Mutual X25519, gia cố bảo mật (`OPENSSL_cleanse` destructor, trần KDF 2,000,000 vòng, quyền file DB `0600`) và +5 test + `perf_benchmark` (**51/51 PASS, 5/5 CTest suites**). |

---

## 2. Bảng đối chiếu 1–1 yêu cầu [Lab02.pdf](Lab02.pdf) với hiện trạng xác minh

| Yêu cầu trong đề `Lab02.pdf` | Triển khai thực tế trong `project_02_source/` | Bằng chứng kiểm thử (51 ca + benchmark; 5/5 CTest PASS ngày 26/12/2026) | Trạng thái |
| --- | --- | --- | --- |
| **Ngôn ngữ C++/Rust/Go & thư viện chuẩn** | C++17, OpenSSL 4.1.1 (`libcrypto`), SQLite 3.47.2, `cpp-httplib` 0.18.3, `nlohmann/json` 3.11.3. | Build Release 0 cảnh báo (`-Wall -Wextra -Wpedantic`) trên GCC 16.2.0 / CMake 4.5.1 / Ninja 1.13.2. | Đã xác minh |
| **1. Xác thực người dùng & phiên JWT** | Đăng ký/đăng nhập, `HMAC-SHA256(pepper)` + `PBKDF2-HMAC-SHA256` (210k vòng, chặn trần `[10k, 2M]` chống client DoS) + random salt 16B, so sánh `CRYPTO_memcmp`, khóa tạm đăng nhập sai (5 lần/300s → khóa 60s), JWT `HS256`, thu hồi `jti` khi logout, `OPENSSL_cleanse` khóa bí mật trong destructor, quyền file DB `0600`. | `auth_unit_tests` (15/15) + `auth_integration_tests` (6/6). | Đã xác minh |
| **2. Mã hóa phía client (AES) & khóa riêng từng ghi chú** | `AES-256-GCM` (AEAD) với `note_key` ngẫu nhiên 32B/ghi chú, nonce 12B, tag 16B, AAD gắn `note_id`, gói `NSEC` v1; truyền tải `application/octet-stream` không qua Base64; `master_key` tách bằng `PBKDF2 + HKDF` không rời client. | `crypto_unit_tests` (ca 1–7, 13) + `e2e_integration_tests` (ca 1–2, 16) + `perf_benchmark` (1180 MiB/s enc, 1251 MiB/s dec). | Đã xác minh |
| **3. Mã hóa đầu-cuối (DH) & hủy khóa phiên** | Ephemeral `X25519` + `HKDF-SHA256` dẫn xuất khóa phiên bọc `note_key` (kèm chế độ Mutual `X25519` xác thực người gửi trong `DhSessionEngine`), hủy khóa bằng `OPENSSL_cleanse`; bổ sung SHA-256 fingerprint khóa công khai (`--expect-fingerprint`) chống server tráo khóa. | `crypto_unit_tests` (ca 8–12, 14) + `e2e_integration_tests` (ca 4, 5, 9) + `perf_benchmark` (0.36 ms/op). | Đã xác minh |
| **4. Điều khiển chương trình (liệt kê, hủy chia sẻ, xóa)** | CLI `note_cli`: `health`/`ping`, `upload [--ttl]`, `list`, `download`, `delete`, `fingerprint`, `share`, `shares`, `received`, `share-logs`, `unshare`, `purge-shares`, `open`; ẩn mật khẩu nhập tương tác. | `e2e_integration_tests` (ca 1, 3, 7, 12–15) + demo CLI thực tế. | Đã xác minh |
| **5. URL tạm thời & kiểm soát truy cập theo metadata** | URL `/api/v1/shares/<share_id>` (và `/binary`) kiểm tra đúng người nhận (`403`), thu hồi (`410`), hết hạn `now >= expires_at` (`410`), giới hạn số lượt `--max-uses` nguyên tử trước khi đọc đĩa (`410`), tự động xóa vật lý ghi chú hết hạn `--ttl` (`.bin` + SQLite), dọn link `POST /api/v1/shares/purge`, hộp thư nhận `GET /api/v1/shares/received`, nhật ký truy cập `share_access_logs`, bền vững qua restart. | `e2e_integration_tests` (ca 5–16, gồm tranh chấp đồng thời `max_uses`, tự hủy ghi chú TTL, hộp thư nhận và audit log). | Đã xác minh |
| **6. Bộ kiểm thử (`project_02_test/`)** | 5 target CTest (51 test cases + `perf_benchmark`) phủ đủ 4 nhóm yêu cầu của đề, kèm đo thực nghiệm hiệu năng & băng thông. | `ctest --test-dir build --output-on-failure -V`: **5/5 suite, 51/51 ca + `perf_benchmark` PASS (5.70s; GCC 16.2.0 / CMake 4.5.1 / Ninja 1.13.2 / OpenSSL 4.1.1)**. | Đã xác minh |
| **7. Báo cáo PDF (`project_02_report/*.pdf`) & sơ đồ** | Đã có báo cáo DOCX [23120037-23120068-23120074-23120154.docx](../project_02_report/23120037-23120068-23120074-23120154.docx) và bản xuất PDF [23120037-23120068-23120074-23120154.pdf](../project_02_report/23120037-23120068-23120074-23120154.pdf) từ commit `da65726`, kèm bộ sơ đồ [DIAGRAMS.md](DIAGRAMS.md). | Đã có DOCX và PDF trong `project_02_report/`. | Đã hoàn tất (rà soát lần cuối trước khi nén ZIP) |
| **8. Đóng gói ZIP (`23120037-23120068-23120074-23120154.zip`)** | Bố cục 3 thư mục đã sẵn sàng (`project_02_report/` đã dọn sạch file nháp tạm); cần xuất PDF cuối, nén ZIP và kiểm thử giải nén sạch. | Chưa kiểm thử gói ZIP sạch. | **Chưa hoàn tất** |

---

## 3. Các điểm còn mở / việc cần hoàn thiện trước 29/12

1. **Hoàn thiện báo cáo DOCX → PDF:** Phước (leader) ghép nội dung đã xác minh (gồm các bổ sung mới nhất tới `f8ed6fa`), các sơ đồ từ [DIAGRAMS.md](DIAGRAMS.md), số liệu test `46/46 PASS`, thống nhất bảng phiên bản công cụ và chốt Mục 10 cùng cả nhóm; xuất PDF vào `project_02_report/` trước khi đóng gói. Hà duy trì báo cáo Markdown [BAO_CAO_HA.md](BAO_CAO_HA.md) ghi bản nháp và kết quả kiểm tra chéo.
2. **Chốt quyết định thiết kế mở:** xác nhận trong nhóm việc giữ cơ chế tách khóa `PBKDF2 + HKDF` hiện tại (ghi rõ giới hạn so với đề xuất `scrypt`/mật khẩu mở kho riêng ở [DH_KEY_STORAGE.md](DH_KEY_STORAGE.md)), ghi nhận giới hạn lưu bộ đếm rate limiting đăng nhập trong RAM (reset khi restart server) và xác nhận `X25519` đáp ứng yêu cầu DH.
3. **Kiểm tra chéo & đóng gói sạch (26–29/12):** Phong kiểm tra thủ công/ca biên CRUD, demo LAN (nếu cần), đóng gói ZIP và thử giải nén build/chạy lại trên thư mục mới; cả nhóm rà soát không để sót dữ liệu nhạy cảm hay binary tạm.
