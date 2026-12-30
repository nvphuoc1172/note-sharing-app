# Lab 02 — Ứng dụng chia sẻ ghi chú bảo mật

**Hiện trạng 28/12/2026:** Toàn bộ luồng chức năng cốt lõi, tối ưu hiệu năng và gia cố bảo mật (AUTH kèm giới hạn đăng nhập sai, bắt buộc bí mật môi trường & `OPENSSL_cleanse` khóa bí mật, `AES-256-GCM`/`NSEC` v1, truyền tải nhị phân `application/octet-stream` không qua Base64 cùng endpoint lấy khóa nhẹ `/notes/<id>/key`, Notes CRUD kèm ghi chú tự hủy `--ttl` & hỗ trợ tên tệp/mật khẩu tiếng Việt UTF-8 trên Windows CLI, `X25519` DH + Mutual X25519, URL tạm thời giới hạn thời hạn & số lượt, chặn rò rỉ token sang server lạ, xác minh fingerprint khóa công khai, hộp thư nhận `received`, nhật ký truy cập `share-logs`, dọn link hết hạn và ẩn mật khẩu CLI) đã được cài đặt và xác minh **58/58 ca kiểm thử + `perf_benchmark` PASS (6/6 CTest suites)** kèm kịch bản trình diễn tương tác [demo_runner.ps1](project_02_test/demo/demo_runner.ps1) trên Windows x64 MSYS2 UCRT64 (`GCC 16.2.0`, `CMake 4.5.2`, `Ninja 1.13.2`, `OpenSSL 4.1.1`). Xem [hiện trạng & bảng đối chiếu](docs/STATUS.md), [kế hoạch 12 ngày](docs/KE_HOACH_12_NGAY.md), [bộ sơ đồ thiết kế](docs/DIAGRAMS.md) và [hướng dẫn build/test](docs/README.md).

Tài liệu tổng hợp yêu cầu từ [Lab02.pdf](docs/Lab02.pdf), môn Nhập môn mã hóa mật mã, Bộ môn Công nghệ Tri thức. Đây là yêu cầu của bài tập, đối chiếu trạng thái triển khai tại [docs/STATUS.md](docs/STATUS.md).

## 1. Mục tiêu

Xây dựng nền tảng chia sẻ ghi chú an toàn và riêng tư, kết hợp mã hóa phía client, xác thực người dùng, mã hóa đầu cuối và kiểm soát thời gian truy cập.

- Thiết kế hệ thống client–server đơn giản, hoạt động trên cùng một máy hoặc trong mạng nội bộ.
- Mã hóa dữ liệu tại client trước khi tải lên server.
- Xác thực người dùng và quản lý phiên bằng token bảo mật.
- Chia sẻ ghi chú qua URL tạm thời với thời hạn định trước.
- Có bộ kiểm thử và báo cáo về thiết kế, cài đặt, thách thức, giải pháp và hướng cải tiến.

## 2. Chức năng cần triển khai

### 2.1. Xác thực người dùng

- Cho phép đăng ký và đăng nhập.
- Lưu trữ mật khẩu an toàn trên server bằng hashing và các kỹ thuật hỗ trợ như salting/peppering.
- Quản lý phiên làm việc bằng token bảo mật. Đề giới thiệu JWT như một phương án.

### 2.2. Mã hóa và giải mã ghi chú

- Dùng AES để mã hóa ghi chú ở client trước khi gửi lên server.
- Tìm hiểu và chọn mode AES phù hợp để bảo đảm tính bí mật và toàn vẹn dữ liệu.
- Bảo vệ dữ liệu gốc để server không truy cập được nội dung rõ.
- Giải mã được ghi chú cá nhân và ghi chú được chia sẻ.
- Mỗi ghi chú **nên có một khóa mã hóa riêng**, theo định hướng của đề.

### 2.3. Mã hóa đầu cuối và trao đổi khóa

- Sử dụng trao đổi khóa Diffie–Hellman để tạo khóa phiên duy nhất phục vụ mã hóa và giải mã ghi chú được chia sẻ.
- Hủy khóa phiên sau khi sử dụng.
- Kiểm thử quá trình trao đổi khóa và sử dụng khóa phiên.

### 2.4. Quản lý ghi chú

Giao diện điều khiển chương trình cần cho phép người dùng:

- Liệt kê ghi chú.
- Hủy chia sẻ ghi chú.
- Xóa ghi chú.

### 2.5. Chia sẻ qua URL tạm thời

- Tạo URL duy nhất để chia sẻ ghi chú trong thời gian định trước.
- Kiểm tra tính hợp lệ của URL và thời gian hết hạn tại server.
- Từ chối truy cập khi liên kết đã hết hạn.
- Thực thi các quy tắc truy cập theo metadata đã thiết kế.

Đề gợi ý tạo URL từ ID ghi chú, khóa mã hóa, thời gian hết hạn và metadata khác. Nhóm được tự thiết kế cách thực hiện miễn đáp ứng chức năng yêu cầu.

**Các khả năng mở rộng được đề nêu:** giới hạn số lượt truy cập, yêu cầu xác thực để truy cập và tự động xóa dữ liệu hết hạn. Đây không phải các mục bắt buộc riêng trong danh sách chức năng cơ bản.

## 3. Phạm vi và ràng buộc kỹ thuật

- **Ngôn ngữ được phép:** C++, Rust hoặc Go.
- **Giao diện:** không bắt buộc GUI hay CLI; nhóm tự lựa chọn.
- **Lựa chọn của dự án:** dùng CLI theo quyết định đã xác nhận; triển khai các thao tác qua dòng lệnh.
- **Dữ liệu ghi chú:** có thể là tập tin bất kỳ như `.txt`, `.pdf`, `.docx`… Không cần xây dựng trình tạo hoặc soạn thảo ghi chú.
- **Thư viện:** được sử dụng các thư viện mật mã chuẩn, phổ biến thay vì tự cài đặt thuật toán từ đầu.
- Phải kiểm tra mức độ phù hợp, tính chuẩn hóa và khuyến nghị sử dụng thực tế của thư viện; hiểu cách dùng và cấu hình an toàn.
- Liệt kê tên, phiên bản thư viện và công cụ trong báo cáo, bao gồm compiler nếu có, chẳng hạn GCC, Clang hoặc MSVC.

**Baseline đã chốt:** C++17 CLI, demo Windows/MSYS2 UCRT64 (`GCC 16.2.0`, `CMake 4.5.2`, `Ninja 1.13.2`, `OpenSSL 4.1.1`), SQLite3 `3.47.2`, `cpp-httplib 0.18.3`, `nlohmann/json 3.11.3`. Chi tiết tiến độ và các điểm thiết kế còn mở được ghi tại [STATUS.md](docs/STATUS.md).

## 4. Yêu cầu kiểm thử

Chuẩn bị các tập tin hỗ trợ kiểm thử, bao gồm:

| Nhóm kiểm thử | Nội dung cần xác minh |
| --- | --- |
| Xác thực | Đăng ký, đăng nhập, bao gồm các trường hợp lỗi. |
| Mã hóa/giải mã | Kết quả chính xác và khóa mã hóa được bảo vệ. |
| Giới hạn truy cập | Liên kết hết hạn không thể truy cập. |
| Mã hóa đầu cuối | Trao đổi khóa và sử dụng khóa phiên hoạt động đúng. |

Mục kiểm thử trong đề gọi thư mục là `test`; khi đóng gói bài nộp, dùng tên `project_02_test/` theo cấu trúc nộp bài được quy định.

## 5. Yêu cầu báo cáo

Báo cáo ở định dạng PDF, gồm các phần:

1. **Tổng quan ứng dụng:** mục tiêu, hướng dẫn chạy từ mã nguồn, các chức năng đã triển khai và tính năng nâng cao nếu có.
2. **Thiết kế và kiến trúc:** mục đích thiết kế, thành phần chính, công nghệ, tên và phiên bản thư viện/công cụ; kèm sơ đồ thiết kế và sơ đồ luồng hoạt động.
3. **Chi tiết cài đặt:** giải thích các kỹ thuật hoặc tối ưu nếu có, lý do lựa chọn và kết quả thực tiễn, chẳng hạn mức cải thiện tốc độ hoặc lượng dữ liệu.
4. **Thách thức và giải pháp:** vấn đề gặp phải và cách giải quyết.
5. **Kiểm thử:** phương pháp, công cụ/framework và kết quả.
6. **Cải tiến tương lai:** đề xuất cải tiến hoặc tính năng bổ sung.

**Không đưa các đoạn mã nguồn vào báo cáo.**

## 6. Quy định nhóm và thời gian

- Nhóm tối đa **4 sinh viên**.
- Thời gian thực hiện: **3 tuần kể từ lúc đề được đăng trên trang môn học**. Đề không cung cấp ngày hết hạn cụ thể để suy ra từ tài liệu này.
- Phần yêu cầu có chương trình không biên dịch được hoặc bị lỗi sẽ không có điểm cho phần đó.

## 7. Cấu trúc bài nộp

Nén bài làm bằng định dạng **ZIP**, đặt tên bằng MSSV của các thành viên theo thứ tự trong danh sách lớp:

```text
<MSSV1-MSSV2-MSSV3-MSSV4>.zip
├── project_02_source/
│   └── Mã nguồn và các tập tin cần để biên dịch/chạy
├── project_02_report/
│   └── Báo cáo PDF
└── project_02_test/
    └── Các tập tin hỗ trợ kiểm thử
```

Ví dụ cấu trúc trong đề dùng `*.cpp`; phần quy định ngôn ngữ cho phép C++, Rust hoặc Go.

Trong quá trình phát triển, tài liệu dự án được lưu tại `docs/`. Khi đóng gói bài nộp, sao chép các báo cáo PDF cần nộp vào `project_02_report/`.
