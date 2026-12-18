# Kế hoạch Lab02: 18–29/12/2026

Cập nhật ngày 18/12 sau khi đối chiếu commit `5ed7056` của Nhật trên `origin/main`. Phước là lead; nhóm gồm bốn thành viên. Phân công bên dưới là đề xuất, chờ Phước cung cấp thêm thông tin về năng lực và thời gian từng người. Ngày 26–27/12 dành cho debug và kiểm tra; 28–29/12 dự phòng kiểm tra bài nộp. Chưa xác nhận đây là hạn nộp chính thức.

## Công việc Nhật đã thực hiện

Theo Git, `706d8de` và `5ed7056` có tác giả `chauvsnhat`, được xác nhận là Lê Nguyễn Minh Nhật (23120068). Các nội dung dưới đây mô tả mã và tài liệu trong các commit, không thay cho việc nghiệm thu lại:

| Hạng mục | Phần đã có | Bằng chứng |
| --- | --- | --- |
| Nền tảng / AUTH | CMake C++17; server HTTP và CLI; đăng ký, đăng nhập, JWT, thu hồi phiên, kiểm tra quyền, SQLite, thư viện và hướng dẫn build. | `706d8de` |
| Mã hóa / khóa | Mã AES-256-GCM, định dạng NSEC v1, bọc khóa ghi chú và khóa riêng; dẫn xuất phía client bằng PBKDF2 và HKDF. | `5ed7056`, `project_02_source/src/crypto/` trong commit |
| Ghi chú | Repository/service, route và CLI upload, list, download, delete; SQLite và thư mục blobs. | `5ed7056`, `project_02_source/src/notes/` trong commit |
| Chia sẻ | X25519 tạm thời, HKDF, bọc khóa, route tạo/mở/liệt kê/thu hồi chia sẻ và kiểm tra quyền, thời hạn. | `5ed7056`, `project_02_source/src/sharing/` trong commit |
| Kiểm thử | 14 unit + 6 integration AUTH từ commit đầu; thêm 10 unit crypto và 8 integration đầu cuối. Tài liệu commit mới báo **38/38 pass**. | `project_02_test/` và README trong `5ed7056` |
| Hướng dẫn | Commit mới cập nhật thiết kế, API và ví dụ CLI cho ghi chú/chia sẻ. | `docs/README.md`, `docs/DESIGN.md`, `docs/ARCHITECTURE_AND_API.md` trong `5ed7056` |

**Giới hạn kiểm tra:** `origin/main` đã có `5ed7056`, còn nhánh local hiện tại đang ở `7c1ebbf`; mã mới chưa được nhập vào nhánh làm việc. Vì vậy các đường dẫn local trong workspace hiện phản ánh phiên bản cũ. Phiên này chưa build/chạy lại bộ 38 ca; số PASS là kết quả do tài liệu của commit báo cáo. Tài liệu [STATUS.md](STATUS.md) và [kế hoạch cũ](KE_HOACH_LAB02.md) mô tả mốc trước đó, chưa phản ánh commit mới.

## Các điểm cần thống nhất trước khi sửa thiết kế

- Nhánh làm việc có thay đổi tài liệu đã stage; khi tích hợp `5ed7056` cần giữ chúng và xử lý thay đổi chung ở `docs/README.md` cẩn thận.
- Mã mới dùng một mật khẩu đầu vào, PBKDF2 rồi HKDF tách khóa client và dữ liệu xác thực; [đề xuất DH và kho khóa](DH_KEY_STORAGE.md) lại nêu mật khẩu mở kho riêng và scrypt. Nhóm cần đánh giá hai hướng, phạm vi bảo mật và chọn phương án trước khi thay đổi. Không coi một trong hai là đã được nhóm chấp thuận.
- Cần xác nhận với nhóm/giảng viên việc X25519 đáp ứng yêu cầu DH; rà xác minh danh tính public key, xử lý đổi khóa và chia sẻ cũ. Việc có mã X25519 không tự chứng minh các quyết định này đã được chốt.
- Tái chạy test trên toolchain thực tế; đối chiếu phiên bản, hướng dẫn và kết quả. Xác minh migration dữ liệu từ phiên bản cũ, kịch bản hai client, các trường hợp lỗi và bảo mật trước khi kết luận đã nghiệm thu.

## Phân công đề xuất cho phần còn lại

| Người | Công việc đề xuất | Đầu ra / kiểm tra chéo |
| --- | --- | --- |
| Phước — lead | Điều phối review, theo dõi quyết định về DH/kho khóa; rà chia sẻ, người nhận, hết hạn/thu hồi và bản nộp. | Danh sách quyết định/blocker, kết quả kiểm tra share; kiểm tra chéo crypto của Hà. |
| Nhật | Bàn giao `706d8de`, `5ed7056`, hướng dẫn môi trường; hỗ trợ tích hợp, AUTH/schema và sửa lỗi phát hiện. | Lệnh chạy, phiên bản, log thực tế; regression AUTH và quyền; hỗ trợ Phong kiểm tra CRUD. |
| Hà | Rà và tái kiểm tra mã hóa, bảo vệ khóa và các khác biệt thiết kế; tổng hợp báo cáo. | Kiểm tra giải mã đúng byte, sai khóa/tamper; phân tích các lựa chọn khóa và bằng chứng báo cáo; kiểm tra chéo share. |
| Phong | Rà CRUD, API/CLI, storage, migration và hướng dẫn; điều phối demo/đóng gói dưới lead. | Test quyền/restart, hướng dẫn tái hiện, gói thử; kiểm tra chéo AUTH của Nhật. |

Đây là đề xuất công việc tiếp theo; đóng góp đã có của Nhật không được ghi lại như task mới của người khác. Mỗi người bàn giao bằng commit, lệnh/test/log và lỗi còn mở; kết quả, đóng góp và báo cáo phải dựa trên bằng chứng thực tế.

## Lịch đề xuất

| Ngày | Nhật | Hà | Phong | Phước | Đầu ra |
| --- | --- | --- | --- | --- | --- |
| 18/12 | Bàn giao commit, môi trường và hướng dẫn hiện có. | Đọc mã crypto mới và đối chiếu đề xuất kho khóa. | Rà khác biệt nhánh, CRUD/API/CLI và hướng dẫn. | Tổng hợp thay đổi, điều phối tích hợp an toàn và danh sách quyết định. | Xác nhận mốc mã và blocker; chưa coi báo cáo PASS là kết quả chạy lại. |
| 19/12 | Hỗ trợ tích hợp commit mới; build và chạy test, lưu phiên bản/log. | Rà AES/NSEC, test file rỗng, nhị phân và dữ liệu sửa. | Rà schema, lưu trữ và khả năng dùng dữ liệu cũ; chạy thử CLI. | Rà X25519, luồng chia sẻ và câu hỏi cần nhóm/giảng viên chốt. | Bản tích hợp có thể build hoặc lỗi có người xử lý; có quyết định cần chốt. |
| 20/12 | Rà AUTH, KDF và API gói khóa; giải thích hợp đồng hiện có. | So sánh PBKDF2/HKDF hiện tại với đề xuất kho khóa; ghi câu hỏi và bằng chứng. | Kiểm tra upload/list/download/delete, quyền và restart. | Kiểm tra tạo/mở/thu hồi share, sai người nhận và hết hạn. | Ma trận trạng thái: đã chạy, chưa chạy, lỗi và quyết định đang chờ. |
| 21/12 | Sửa lỗi AUTH/schema đã xác định và chạy lại test liên quan. | Sửa lỗi crypto đã xác định theo quyết định được duyệt. | Sửa lỗi CRUD/storage và kiểm tra migration theo phạm vi chốt. | Sửa lỗi share được xác định; theo dõi kết quả trao đổi thiết kế. | Các lỗi có chủ sở hữu, bước tái hiện và bằng chứng sau sửa. |
| 22/12 | Regression token, quyền và dữ liệu tài khoản. | Kiểm tra sai khóa/tamper/AAD và không để lại file rõ lỗi. | Demo ghi chú cá nhân, so sánh file gốc và file tải về. | Kiểm tra trước/đúng/sau hạn, thu hồi và sai người nhận. | M1: nghiệm thu thực tế ghi chú cá nhân hoặc ghi rõ blocker. |
| 23/12 | Rà quyền trên note/share API, kiểm tra chéo CRUD. | Kiểm tra khóa và giải mã phía nhận. | Phối hợp demo hai profile/client theo hướng dẫn. | Điều phối demo share hai client, bao gồm người gửi offline. | M2: có log demo chia sẻ hoặc danh sách lỗi còn mở. |
| 24/12 | Chạy regression và hỗ trợ sửa lỗi tích hợp. | Rà bảo mật, gửi phần mô tả và bằng chứng cho báo cáo. | Rà hướng dẫn cài/build/run và đóng gói thử. | Rà yêu cầu, quyết định thiết kế và giới hạn thực tế. | Bản tích hợp và bằng chứng từng module; không ghi kết quả chưa kiểm chứng. |
| 25/12 | Gửi nội dung AUTH/scaffold, kiểm tra kết quả test. | Tổng hợp báo cáo dựa trên bằng chứng nhận được. | Tạo gói thử, kiểm tra cấu trúc và lệnh chạy. | Kiểm tra chéo gói thử, yêu cầu và nội dung đóng góp. | Bản thử và danh sách lỗi, chuẩn bị cho hai ngày debug. |
| 26/12 | Debug AUTH/quyền, test token và truy cập chéo. | Debug crypto, sai khóa, tamper và mở lại kho khóa. | Debug CRUD/storage, restart và xóa ghi chú. | Debug share, người nhận, thời hạn và thu hồi. | **Debug và kiểm tra:** ghi lỗi, lệnh, người xử lý, kết quả. |
| 27/12 | Regression sau sửa và kiểm tra chéo CRUD. | Kiểm tra chéo share; hoàn thiện DOCX/PDF theo bằng chứng. | Giải nén gói thử, build và demo; sửa hướng dẫn theo kết quả. | Kiểm tra chéo crypto, báo cáo và gói thử. | **Debug và kiểm tra:** bản ứng viên, danh sách phần chưa đạt. |
| 28/12 | Kiểm tra source/test/hướng dẫn, hỗ trợ sửa lỗi phát hiện. | Rà PDF, mục lục, số trang và tính đúng của nội dung. | Kiểm tra cấu trúc gói và chạy lại phần bị ảnh hưởng nếu sửa. | Lead kiểm tra chéo gói, đóng góp và yêu cầu. | **Dự phòng kiểm tra bài nộp:** sửa và kiểm tra lại các lỗi phát hiện. |
| 29/12 | Hỗ trợ kiểm tra cuối và test liên quan nếu có sửa. | Cập nhật và kiểm tra lại PDF nếu có thay đổi được xác minh. | Đóng gói bản cuối và bàn giao người nhóm chọn. | Lead kiểm tra bản cuối, xác nhận người nộp và trạng thái cùng nhóm. | **Dự phòng kiểm tra bài nộp:** chỉ ghi đã nộp khi có bằng chứng. |

Nếu M1 hoặc M2 chưa đạt, lead phân lại người hỗ trợ theo blocker; không ghi đạt khi chưa kiểm tra. Ngày dự phòng không thay thế việc kiểm thử trong quá trình làm.

## Kiểm thử và báo cáo

Chạy bộ test từ bản tích hợp, ghi commit, công cụ, lệnh, kết quả và lỗi. Kiểm tra thủ công file nhỏ tổng hợp, hai người dùng, đúng/sai người nhận, ranh giới hết hạn, thu hồi và restart. Hết hạn/thu hồi chỉ chặn truy cập tiếp từ server, không thu hồi dữ liệu đã tải.

Mỗi thành viên cung cấp nội dung và bằng chứng phần mình; Hà tổng hợp [DOCX](../project_02_report/23120037-23120068-23120074-23120154.docx), theo mẫu Lab01, không chèn code hoặc ảnh code. Không tự điền kết quả, đóng góp, số đo hay tài liệu tham khảo chưa xác minh. Kiểm tra gói source/test/report, dữ liệu nhạy cảm, tên file, hạn nộp và người nộp trước khi bàn giao.
