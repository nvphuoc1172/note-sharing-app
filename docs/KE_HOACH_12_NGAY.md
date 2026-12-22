# Kế hoạch Lab02 theo yêu cầu bài tập

Giai đoạn nhóm thống nhất: **18–29/12/2026**. Phước là lead; nhóm gồm bốn thành viên. Ngày **26–27/12** dành cho debug và kiểm tra, **28–29/12** dự phòng kiểm tra bài nộp. Phân công dưới đây là đề xuất, chờ Phước cung cấp thêm thông tin về năng lực và thời gian của từng người; 29/12 chưa được xác nhận là hạn nộp chính thức.

Các nhóm yêu cầu đã được đối chiếu trực tiếp với đề gốc [Lab02.pdf](Lab02.pdf) (xem bảng đối chiếu 1–1 tại [STATUS.md](STATUS.md)). Cập nhật ngày **20/12/2026**: Phước nhận thêm **Nhóm 1** (cải tiến code/test bảo mật chia sẻ & CLI) và **Nhóm 3** (bộ sơ đồ báo cáo, đồng bộ tài liệu và điều phối nghiệm thu).

## Hiện trạng và cách ghi nhận (Cập nhật 22/12/2026)

- Nhánh `main` tại `f8ed6fa` đã gom đầy đủ commit của cả 4 thành viên: Nhật (`706d8de`, `5ed7056` — mã lõi AUTH/Crypto/Notes/Sharing và 38 test ban đầu), Hà (`1600a91`, `f15518d` — bản nháp báo cáo [BAO_CAO_HA.md](BAO_CAO_HA.md), bí danh CLI `health` và test tranh chấp đồng thời `max_uses`), Phước (`72134eb` — xác minh SHA-256 fingerprint khóa `X25519`, `--max-uses`, `purge-shares`, ẩn mật khẩu CLI, bộ 6 sơ đồ [DIAGRAMS.md](DIAGRAMS.md) và đồng bộ tài liệu), và Phong (`f8ed6fa` — login rate limiting và nhật ký truy cập link `share_access_logs` / `share-logs`).
- Phiên kiểm tra ngày **22/12/2026** trên máy Phước (Windows x64 MSYS2 UCRT64: `GCC 16.2.0`, `CMake 4.5.2`, `Ninja 1.13.2`, `OpenSSL 4.1.1`) đã build Release **0 cảnh báo** (`-Wall -Wextra -Wpedantic`) và xác minh toàn bộ **46/46 PASS (4/4 CTest suites, 5.13s)**.
- Mỗi hạng mục chỉ được đánh dấu hoàn thành sau khi có commit, môi trường, lệnh/test, kết quả thực tế và người kiểm tra chéo; ghi rõ lỗi hoặc giới hạn còn lại.

## 1. Xác thực người dùng và quản lý phiên

**Yêu cầu:**

Đăng ký, đăng nhập; bảo vệ mật khẩu phía server bằng băm và kỹ thuật hỗ trợ; quản lý phiên bằng token bảo mật. Đối chiếu [README §2.1](../README.md#21-xác-thực-người-dùng).

**Đã có:**

Nhật đã đưa vào source AUTH, password hashing, JWT, logout/thu hồi và các test AUTH trong `706d8de`; `5ed7056` mở rộng AUTH phục vụ gói khóa; Phong bổ sung login rate limiting (5 lần sai/300s → khóa 60s) và unit test trong `f8ed6fa`. Bằng chứng: [auth](../project_02_source/src/auth/), [auth_routes.cpp](../project_02_source/src/server/auth_routes.cpp), [test AUTH](../project_02_test/README.md).

**Phụ trách đề xuất:**

Nhật; Phong kiểm tra chéo.

**Việc còn lại:**

- [ ] Chạy lại đăng ký, đăng nhập, sai thông tin, token hết hạn/sửa/thu hồi; lưu lệnh, phiên bản và kết quả.
- [ ] Kiểm tra xác thực và quyền trên API ghi chú/chia sẻ thực tế; sửa lỗi được xác định và chạy lại test liên quan.
- [ ] Rà tương thích tài khoản/dữ liệu cũ sau thay đổi AUTH và schema; ghi rõ kết quả hoặc giới hạn.

**Tiêu chí hoàn thành:**

Luồng đúng chạy được, ca lỗi bị từ chối đúng như thiết kế đã thống nhất; có bằng chứng test và không còn lỗi chặn yêu cầu.

## 2. Mã hóa, giải mã và bảo vệ khóa ghi chú

**Yêu cầu:**

Dùng AES mã hóa tại client trước khi gửi, bảo vệ tính bí mật và toàn vẹn, giải mã ghi chú cá nhân/chia sẻ; đề định hướng mỗi ghi chú có khóa riêng. Đối chiếu [README §2.2](../README.md#22-mã-hóa-và-giải-mã-ghi-chú).

**Đã có:**

Nhật bổ sung AES-256-GCM/NSEC, bọc khóa và dẫn xuất khóa phía client trong `5ed7056`; có test crypto. Bằng chứng: [src/crypto](../project_02_source/src/crypto/), [crypto_unit_tests.cpp](../project_02_test/crypto_unit_tests.cpp).

**Phụ trách đề xuất:**

Hà; Phước kiểm tra chéo; Nhật hỗ trợ giải thích mã đã viết.

**Việc còn lại:**

- [ ] Chạy lại mã hóa/giải mã file tổng hợp, file nhị phân và file rỗng; so sánh file sau giải mã với bản gốc.
- [ ] Kiểm tra sai khóa và sửa bản mã, tag, nonce hoặc metadata; xác nhận xử lý file đầu ra khi giải mã thất bại.
- [ ] Rà đường đi và lưu trữ khóa, vòng đời khóa và khả năng mở lại ghi chú; ghi bằng chứng và giới hạn.
- [ ] Cùng Nhật và Phước đối chiếu cách PBKDF2/HKDF hiện tại với [đề xuất mật khẩu mở kho riêng và scrypt](DH_KEY_STORAGE.md); trình nhóm quyết định trước khi sửa thiết kế.

**Tiêu chí hoàn thành:**

File hợp lệ khôi phục đúng byte, sai khóa/dữ liệu bị sửa bị từ chối; có bằng chứng bảo vệ khóa theo phương án đã chốt và kết quả kiểm tra thực tế.

## 3. Mã hóa đầu cuối và trao đổi khóa

**Yêu cầu:**

Dùng Diffie–Hellman tạo khóa phiên cho ghi chú chia sẻ, hủy khóa phiên sau sử dụng và kiểm thử quá trình trao đổi/sử dụng khóa. Đối chiếu [README §2.3](../README.md#23-mã-hóa-đầu-cuối-và-trao-đổi-khóa).

**Đã có:**

Nhật thêm X25519 tạm thời, HKDF, bọc khóa và test trong `5ed7056`. Phiên 20/12 của Phước đã bổ sung tính/xác minh SHA-256 fingerprint khóa công khai `X25519` (`fingerprint`, `whoami`, `share --expect-fingerprint`) kèm 2 unit test và 1 E2E test chặn server tráo khóa; đã chạy lại toàn bộ test (`43/43 PASS`) và demo thực tế 3 user (`alice` logout → `bob` giải mã trùng SHA-256, `eve` bị `FORBIDDEN`). Bằng chứng: [dh_session.cpp](../project_02_source/src/sharing/dh_session.cpp), [key_manager.cpp](../project_02_source/src/crypto/key_manager.cpp), [test crypto và đầu cuối](../project_02_test/README.md).

**Phụ trách:**

Phước; Hà kiểm tra chéo; Nhật hỗ trợ review.

**Việc còn lại:**

- [ ] Xác nhận với nhóm/giảng viên nếu cần rằng X25519 đáp ứng yêu cầu DH; ghi quyết định.
- [x] Chạy lại test hai phía tạo khóa, bọc/mở khóa và xác minh fingerprint chống server tráo khóa (`crypto_unit_tests` 12/12, `e2e_integration_tests` 11/11 PASS trên máy Phước ngày 20/12).
- [x] Demo thực tế 3 client (`alice`, `bob`, `eve`) qua CLI với người gửi đã logout; xác nhận SHA-256 file giải mã khớp bản gốc.
- [ ] Hà kiểm tra chéo phần fingerprint mới; chốt ghi nhận giới hạn đổi khóa và chia sẻ cũ trong báo cáo.

**Tiêu chí hoàn thành:**

Phương án DH được xác nhận phù hợp; hai phía trao đổi và sử dụng khóa theo thiết kế, giải mã đúng và ca sai bị từ chối; có kết quả kiểm tra và giới hạn thực tế.

## 4. Quản lý ghi chú

**Yêu cầu:**

Có thao tác liệt kê ghi chú, hủy chia sẻ và xóa ghi chú. Upload/download và CLI là phần dự án dùng để vận hành luồng đã chọn. Đối chiếu [README §2.4](../README.md#24-quản-lý-ghi-chú).

**Đã có:**

Nhật thêm service/repository, route và CLI cho CRUD trong `5ed7056`. Bằng chứng: [src/notes](../project_02_source/src/notes/), [client_main.cpp](../project_02_source/src/client/client_main.cpp).

**Phụ trách đề xuất:**

Phong; Nhật kiểm tra chéo.

**Việc còn lại:**

- [ ] Thử upload/list/download/delete và hủy chia sẻ theo hướng dẫn trên dữ liệu tổng hợp; ghi lệnh/kết quả.
- [ ] Kiểm tra truy cập chéo, ID không tồn tại, restart và tác động của xóa ghi chú lên link.
- [ ] Rà đường dẫn lưu SQLite/blobs và khả năng dùng dữ liệu cũ; cập nhật hướng dẫn theo kết quả thực tế.

**Tiêu chí hoàn thành:**

Người dùng thực hiện được các thao tác bắt buộc, quyền và trạng thái sau restart/xóa được kiểm tra; có lệnh demo và kết quả.

## 5. Chia sẻ qua URL tạm thời

**Yêu cầu:**

Tạo URL duy nhất có thời hạn; server kiểm tra tính hợp lệ và từ chối truy cập khi hết hạn. Đối chiếu [README §2.5](../README.md#25-chia-sẻ-qua-url-tạm-thời).

**Đã có:**

Nhật thêm route/service/repository chia sẻ, thời hạn và thu hồi trong `5ed7056`. Phước bổ sung giới hạn số lượt (`--max-uses`, đếm nguyên tử `access_count`), `POST /api/v1/shares/purge`, `purge-shares` và ẩn mật khẩu CLI trong `72134eb`; Hà bổ sung test tranh chấp đồng thời `max_uses` trong `f15518d`; Phong bổ sung bảng `share_access_logs`, endpoint `GET /api/v1/shares/<share_id>/logs`, lệnh CLI `share-logs` và E2E test trong `f8ed6fa`. Bằng chứng: [share_service.cpp](../project_02_source/src/sharing/share_service.cpp), [share_repository.cpp](../project_02_source/src/sharing/share_repository.cpp), [share_routes.cpp](../project_02_source/src/server/share_routes.cpp).

**Phụ trách:**

Phước; Hà kiểm tra chéo; Phong hỗ trợ CLI và lưu trữ.

**Việc còn lại:**

- [x] Tạo/mở/liệt kê/thu hồi/dọn link; kiểm tra đúng/sai người nhận, giới hạn `--max-uses` và quyền sở hữu (CTest `43/43 PASS` + demo CLI 20/12).
- [x] Kiểm tra trước, đúng và sau thời điểm hết hạn (cả đồng hồ giả lập lẫn `TTL=2s` đồng hồ thực), thu hồi và restart server.
- [ ] Hà kiểm tra chéo bản bổ sung `--max-uses` / `purge-shares` và cập nhật mô tả vào báo cáo DOCX cuối.

**Tiêu chí hoàn thành:**

Link hợp lệ truy cập được theo thiết kế, link hết hạn/thu hồi hoặc truy cập sai bị từ chối; server thực thi kiểm tra, có bằng chứng. Thu hồi không lấy lại dữ liệu người nhận đã tải.

## 6. Kiểm thử và nghiệm thu toàn bộ

**Yêu cầu:**

Kiểm tra xác thực, mã hóa/giải mã và bảo vệ khóa, giới hạn thời gian, trao đổi khóa và mã hóa đầu cuối. Đối chiếu [README §4](../README.md#4-yêu-cầu-kiểm-thử).

**Đã có:**

4 bộ test trong [project_02_test](../project_02_test/); đã chạy xác minh **46/46 PASS (4/4 CTest suites, 5.13s)** tại `f8ed6fa` ngày 22/12/2026 trên MSYS2 UCRT64 (`GCC 16.2.0`, `CMake 4.5.2`, `Ninja 1.13.2`, `OpenSSL 4.1.1`).

**Phụ trách đề xuất:**

Cả nhóm; Phong tổng hợp log, Phước theo dõi nghiệm thu.

**Việc còn lại:**

- [ ] Build trên môi trường thật, ghi phiên bản compiler, CMake, OpenSSL và các thư viện; chạy CTest và lưu kết quả cùng commit.
- [ ] Lập bảng đối chiếu từng yêu cầu với ca test, kết quả, người kiểm tra và lỗi; bổ sung kiểm tra những chỗ còn thiếu theo kết quả rà soát.
- [ ] Kiểm tra thủ công luồng hai client và làm lại từ gói giải nén sạch; dùng fixture nhỏ, tổng hợp.
- [ ] Ngày 26–27/12 tập trung debug, kiểm tra chéo và chạy lại test liên quan sau mỗi sửa.

**Tiêu chí hoàn thành:**

Có kết quả thực tế tái hiện được cho các nhóm trong đề; lỗi còn lại được ghi rõ và không bị trình bày thành kết quả đạt.

## 7. Báo cáo và đóng gói bài nộp

**Yêu cầu:**

Báo cáo PDF về tổng quan, thiết kế/kiến trúc, cài đặt, thách thức, kiểm thử và hướng cải tiến; ZIP chứa source, report và test theo bố cục đề. Đối chiếu [README §5 và §7](../README.md#5-yêu-cầu-báo-cáo).

**Đã có:**

- Báo cáo Markdown của Hà [BAO_CAO_HA.md](BAO_CAO_HA.md), gộp bản nháp và nhật ký kiểm tra chéo.
- Bộ 6 sơ đồ thiết kế, phân cấp khóa, lược đồ DB và luồng hoạt động (Mermaid) tại [DIAGRAMS.md](DIAGRAMS.md) do Phước tạo ngày 20/12.
- [DOCX báo cáo](../project_02_report/23120037-23120068-23120074-23120154.docx) là bản editable chính thức, chưa hoàn thiện nội dung cuối và chưa xuất PDF.

**Phụ trách:**

Phước (leader) hoàn thiện DOCX → PDF, cung cấp nội dung tổng thể và điều phối chốt mục 10; Hà duy trì một file báo cáo Markdown và ghi kết quả kiểm tra chéo; Phong chuẩn bị và kiểm thử gói ZIP sạch; Nhật rà phần AUTH/kiến trúc.

**Việc còn lại:**

- [x] Tạo bộ sơ đồ kiến trúc, khóa, DB và luồng hoạt động tại [DIAGRAMS.md](DIAGRAMS.md) và lập bảng đối chiếu 1–1 với [Lab02.pdf](Lab02.pdf) tại [STATUS.md](STATUS.md).
- [ ] Phước (leader) chuyển nội dung đã rà soát + xuất hình sơ đồ vào [23120037-23120068-23120074-23120154.docx](../project_02_report/23120037-23120068-23120074-23120154.docx), thống nhất bảng phiên bản công cụ và chốt Mục 10 (Bảng đánh giá thành viên). Hà duy trì báo cáo Markdown [BAO_CAO_HA.md](BAO_CAO_HA.md) với các kết quả thuộc phần mình. Không chèn code/ảnh code vào DOCX.
- [ ] Xuất PDF trong `project_02_report/`, kiểm tra bố cục, mục lục, số trang (`BAO_CAO_LAB02_TAM.md` đã được Hà chuyển sang `docs/BAO_CAO_HA.md` trong `f15518d`).
- [ ] Tạo ZIP `23120037-23120068-23120074-23120154.zip` có `project_02_source/`, `project_02_report/`, `project_02_test/`; giải nén sạch, build và demo lại; kiểm tra dữ liệu nhạy cảm.
- [ ] Ngày 28–29/12 dự phòng kiểm tra bài nộp; xác nhận hạn chính thức, người nộp, đúng file và trạng thái nộp với nhóm.

**Tiêu chí hoàn thành:**

PDF và gói bài nộp đúng yêu cầu đã đối chiếu, người khác tái hiện được theo hướng dẫn; chỉ ghi đã nộp khi có xác nhận thực tế.

## Ưu tiên chung

Trước 26/12 ưu tiên xác nhận thiết kế còn mở, chạy lại baseline, kiểm tra lần lượt từng yêu cầu và chuẩn bị gói thử. Nếu một yêu cầu chưa đạt, Phước phân người hỗ trợ theo lỗi và điều chỉnh phạm vi công việc; không tự đánh dấu hoàn thành. Hai ngày debug và hai ngày dự phòng vẫn giữ nguyên, không thay thế việc kiểm tra trong lúc triển khai.
