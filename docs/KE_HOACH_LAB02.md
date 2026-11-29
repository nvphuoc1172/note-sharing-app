# Kế hoạch thực hiện Lab02 trong 2 tuần

## 1. Mục tiêu và lịch thực hiện

Hoàn thành ứng dụng **chia sẻ ghi chú bảo mật** trong 14 ngày, gồm mã nguồn client–server, bộ kiểm thử, hướng dẫn chạy, báo cáo PDF và ZIP đúng cấu trúc bài nộp.

- **Ngày 1–7:** chốt thiết kế, triển khai các module và tích hợp luồng ghi chú cá nhân.
- **Ngày 8–10:** hoàn thiện chia sẻ đầu cuối, URL tạm thời và kiểm thử tích hợp.
- **Ngày 11–12:** sửa lỗi, kiểm tra chéo và hoàn thiện báo cáo.
- **Ngày 13–14:** chạy thử từ bản đóng gói, rà soát PDF và dự phòng sự cố.

Khung thực hiện nội bộ: **02–16/12/2026**, theo trao đổi của nhóm. Tiếp tục dùng **Ngày 1–14** để bố trí linh hoạt trong khung này, không ấn định ngày bắt đầu cụ thể; khung có 15 ngày lịch nên có thể dành một ngày dự phòng. Thời hạn theo đề là ba tuần từ ngày đăng trên trang môn học; ngày 16/12 là mốc nội bộ, chưa phải hạn nộp được xác nhận trên trang môn học.

Đây là bản dự thảo để nhóm thảo luận sau khi đánh giá độ khó và khả năng tham gia của từng người. Các phân công dưới đây là đề xuất cho Lab02, không phải ghi nhận công việc đã hoàn thành. **Giao diện đã chốt: CLI**, các thao tác thực hiện qua dòng lệnh. Ngôn ngữ và thư viện chưa chốt; mục tiêu là thống nhất trước khi triển khai các module trong Ngày 1.

## 2. Phạm vi và tiêu chí hoàn thành

| Hạng mục | Điều kiện nghiệm thu |
| --- | --- |
| Client–server | Client và server là các thành phần riêng, giao tiếp được trên cùng máy hoặc trong LAN. |
| Xác thực | Đăng ký, đăng nhập và quản lý phiên bằng token; mật khẩu được lưu an toàn; từ chối yêu cầu không hợp lệ. |
| Mã hóa ở client | Mã hóa AES trước khi gửi; chọn mode bảo đảm bí mật và toàn vẹn; server không nhận nội dung rõ hoặc khóa giải mã ghi chú ở dạng rõ. |
| Quản lý khóa | Có cách bảo vệ và lấy lại khóa theo phạm vi đã chốt; mỗi ghi chú có khóa riêng theo thiết kế của nhóm. |
| Quản lý ghi chú | Tải lên, liệt kê, tải về/giải mã, hủy chia sẻ và xóa; kiểm tra quyền sở hữu ở server. |
| Chia sẻ đầu cuối | Hai client trao đổi khóa Diffie–Hellman, sử dụng khóa phiên để chia sẻ và kết thúc vòng đời khóa sau khi dùng. |
| URL tạm thời | Tạo link, kiểm tra tính hợp lệ và thời hạn ở server; link hết hạn hoặc bị thu hồi không lấy được dữ liệu. |
| Kiểm thử | Có test xác thực, mã hóa/giải mã, bảo vệ khóa, giới hạn truy cập và trao đổi khóa; lưu lệnh chạy cùng kết quả thực tế. |
| Báo cáo và bài nộp | Báo cáo đủ mục theo đề, giữ format mẫu; ZIP giải nén, build và chạy được theo hướng dẫn. |

Chỉ làm giới hạn lượt truy cập, link dùng một lần, tự động xóa dữ liệu hết hạn hoặc trang trí giao diện sau khi các chức năng cơ bản đạt nghiệm thu. Không xây dựng trình soạn thảo ghi chú.

## 3. Phân công từng thành viên

| Thành viên | MSSV | Phần phụ trách chính | Trách nhiệm phối hợp | Người dự phòng |
| --- | --- | --- | --- | --- |
| Nguyễn Thanh Khánh Hà | 23120037 | Đăng ký/đăng nhập, bảo vệ mật khẩu, token và kiểm tra quyền truy cập. | Tổng hợp báo cáo; phối hợp với Phong nối tài khoản, phiên và API ghi chú. | Phong |
| Lê Nguyễn Minh Nhật | 23120068 | AES ở client, định dạng dữ liệu mã hóa, khóa từng ghi chú và lưu trữ khóa phía client. | Phối hợp với Phước nối mã hóa ghi chú vào luồng chia sẻ; kiểm thử toàn vẹn và bảo vệ khóa. | Phước |
| Nguyễn Thanh Phong | 23120154 | Khung client–server, build, lưu bản mã/metadata và CLI thao tác ghi chú. | Điều phối build/tích hợp, hướng dẫn chạy và đóng gói; hỗ trợ Hà nối luồng xác thực. | Hà |
| Nguyễn Văn Phước | 23120074 | Trao đổi khóa DH, chia sẻ đầu cuối, URL tạm thời, kiểm tra hết hạn và thu hồi link. | Điều phối kịch bản chia sẻ tích hợp; hỗ trợ Nhật rà soát luồng sử dụng khóa. | Nhật |

Mỗi người bàn giao **code + test + cách chạy + phần báo cáo tương ứng**. Hà tổng hợp báo cáo, Phong điều phối build; tác giả từng module vẫn chịu trách nhiệm sửa lỗi và giải thích phần mình. Người dự phòng phải tự chạy được module đã nhận.

### Các task và phụ thuộc

| Task | Người chính | Công việc và đầu ra | Phụ thuộc | Hạn | Điều kiện nghiệm thu |
| --- | --- | --- | --- | --- | --- |
| APP-01 | Phong | Khung client/server, cấu hình, build và giao thức request/response. | Quyết định Ngày 1. | Cuối Ngày 2 | Cả nhóm build được; client gọi được server; có quy ước mã lỗi. |
| AUTH-01 | Hà | Tài khoản, đăng ký/đăng nhập, hashing mật khẩu và dữ liệu tài khoản. | APP-01; thiết kế lưu trữ. | Cuối Ngày 4 | Test thành công/thất bại; không lưu hay log mật khẩu rõ. |
| AUTH-02 | Hà | Phát hành/kiểm tra token, hết phiên và kiểm tra chủ sở hữu tài nguyên. | AUTH-01; API ghi chú. | Cuối Ngày 6 | Token sai/hết hạn và truy cập ghi chú người khác bị từ chối. |
| CRYPT-01 | Nhật | API AES, định dạng bản mã, nonce/IV và dữ liệu kiểm tra toàn vẹn theo mode đã chọn. | Thư viện và định dạng Ngày 1. | Cuối Ngày 4 | Giải mã khôi phục đúng file; sai khóa hoặc bản mã bị sửa phải báo lỗi. |
| CRYPT-02 | Nhật | Sinh khóa từng ghi chú; bảo vệ, lưu và lấy lại khóa theo phạm vi đã chốt. | CRYPT-01; luồng đăng nhập và chia sẻ. | Cuối Ngày 6 | Client đọc được ghi chú sau khi mở lại theo thiết kế; server không có khóa giải mã ở dạng rõ. |
| APP-02 | Phong | Lưu bản mã/metadata; upload, list, download, delete; CLI thao tác tương ứng. | APP-01; AUTH-02; CRYPT-01/02. | Cuối Ngày 7 | Hoàn thành luồng ghi chú cá nhân từ đăng nhập đến tải về/giải mã qua CLI. |
| SHARE-01 | Phước | Luồng DH giữa hai client, dẫn xuất/sử dụng khóa phiên theo thư viện và kết thúc phiên. | CRYPT-01; giao diện khóa, định danh và luồng chia sẻ đã chốt Ngày 1. | Cuối Ngày 5 | Test hai phía độc lập; bản mã chia sẻ chỉ được giải mã khi có khóa phù hợp. |
| SHARE-02 | Phước | Tạo/mở link tạm thời, lưu metadata hết hạn, xác minh quyền và thu hồi chia sẻ. | SHARE-01; APP-02; AUTH-02; CRYPT-02. | Cuối Ngày 8 | Hai client chia sẻ được; hết hạn/thu hồi/sửa link không vượt qua kiểm tra. |

SHARE-01 được kiểm thử độc lập trước; SHARE-02 chỉ nghiệm thu sau khi ghép với dữ liệu và xác thực thật. Có thể dùng dữ liệu giả lập để phát triển module trong lúc chờ, nhưng không dùng kết quả đó thay cho kiểm thử tích hợp cuối cùng.

## 4. Các quyết định phải chốt trong Ngày 1

| Quyết định | Người chuẩn bị | Kết quả cần ghi lại |
| --- | --- | --- |
| Ngôn ngữ, hệ điều hành demo, thư viện và công cụ build/test; cấu trúc lệnh CLI. | Phong tổng hợp; cả nhóm thống nhất. | Công nghệ, phiên bản, lệnh cài/build mẫu và quy ước sử dụng CLI. |
| Người nhận cần đăng nhập hay không; có phải cùng online khi chia sẻ không. | Phước + Hà. | Một kịch bản chia sẻ chính, xác định danh tính và điều kiện tham gia. |
| Bảo vệ khóa, đăng nhập lại, sử dụng trên máy khác và xử lý mất khóa. | Nhật + Hà. | Phạm vi được hỗ trợ và vòng đời từng loại khóa. |
| Định dạng bản mã, metadata và luồng phân phối khóa. | Nhật + Phước + Phong. | Trường dữ liệu, kiểu, đơn vị, bên tạo/bên đọc; tránh gửi khóa giải mã cho server. |
| API, storage, lỗi và quy tắc kiểm tra quyền. | Phong + Hà + Phước. | Danh sách thao tác; request/response; quyền sở hữu và cách lưu dữ liệu. |
| Thời hạn link, UTC, thu hồi và tác động khi xóa ghi chú. | Phước + Phong. | Quy tắc tại thời điểm hết hạn; hành vi khi restart, thu hồi và xóa. |
| Lịch làm, cập nhật hằng ngày, người nộp và người kiểm tra nộp. | Cả nhóm. | Ngày bắt đầu, thời điểm bàn giao và người nhận từng việc. |

Chốt phần giao tiếp chung trước khi triển khai độc lập. Khi đổi giao thức hoặc định dạng dữ liệu, cập nhật tài liệu và báo những người bị ảnh hưởng trước khi ghép code. Nếu thiếu thông tin hoặc có mâu thuẫn, hỏi lại ngay thay vì tự ghi thành quyết định đã thống nhất.

Lab02 cho phép dùng thư viện mật mã chuẩn. Dùng Lab01 để tham khảo tư duy và luồng trao đổi khóa; không tự mang ràng buộc C++14 hoặc số học 512 bit của Lab01 sang Lab02.

## 5. Lịch chi tiết tuần 1

| Ngày | Hà | Nhật | Phong | Phước | Đầu ra chung cuối ngày |
| --- | --- | --- | --- | --- | --- |
| 1 | Đề xuất dữ liệu tài khoản, mật khẩu và phiên. | Đề xuất AES, định dạng bản mã và cách bảo vệ khóa. | Chuẩn bị cấu trúc source/test; đề xuất stack, giao thức và build. | Vẽ luồng chia sẻ, DH, nhận khóa và vòng đời link. | Chốt các quyết định ở mục 4; mỗi người nhận task và giao diện module. |
| 2 | Dựng module tài khoản và kiểm tra đầu vào. | Dựng module mã hóa/giải mã và fixture file nhỏ. | Hoàn thành APP-01; giúp cả nhóm chạy client/server mẫu. | Dựng module DH với hai phía độc lập và ca kiểm tra đầu tiên. | Bốn module có khung gọi được; request/response và định dạng dữ liệu được ghi lại. |
| 3 | Cài đăng ký và lưu dữ liệu mật khẩu an toàn. | Hoàn thiện AES; kiểm tra sai khóa và bản mã bị sửa. | Dựng lưu bản mã/metadata, API upload/list với dữ liệu thử. | Hoàn thiện trao đổi khóa và luồng sử dụng khóa phiên thử nghiệm. | Có bản đầu của module; mỗi người ghi quyết định và các vấn đề thực tế cho báo cáo. |
| 4 | Hoàn thành AUTH-01; test đăng ký trùng, đầu vào lỗi và sai mật khẩu. | Hoàn thành CRYPT-01; bàn giao định dạng/API cho Phong và Phước. | Nối giao diện đăng ký/đăng nhập; ghép upload bản mã và xử lý lỗi. | Ghép DH với mã hóa thử; kiểm tra thất bại khi sai khóa/thông điệp bị sửa. | Nghiệm thu AUTH-01 và CRYPT-01; không gửi file rõ lên server. |
| 5 | Cài token, xác minh phiên và lớp kiểm tra quyền. | Cài khóa riêng từng ghi chú và luồng lưu/lấy lại khóa. | Hoàn thiện download/delete và kiểm tra quyền cùng Hà. | Hoàn thành SHARE-01; dựng dữ liệu link, hết hạn và thu hồi. | Module chia sẻ có test độc lập; các lỗi tích hợp đã có người xử lý. |
| 6 | Hoàn thành AUTH-02; kiểm tra token và truy cập chéo tài khoản. | Hoàn thành CRYPT-02; kiểm tra mở lại client và lấy khóa theo thiết kế. | Ghép toàn bộ luồng ghi chú cá nhân; lưu dữ liệu qua restart server. | Tích hợp API tạo/mở/thu hồi link với storage và auth. | Nghiệm thu AUTH-02/CRYPT-02; thao tác cá nhân chạy với module thật. |
| 7 | Kiểm tra chéo build/storage của Phong; sửa lỗi xác thực. | Kiểm tra chéo DH của Phước; sửa lỗi mã hóa/quản lý khóa. | Hoàn thành APP-02; demo upload → list → download → giải mã → delete. | Kiểm tra chéo AES của Nhật; chạy bản đầu luồng chia sẻ hai client. | Mốc M1: ghi chú cá nhân chạy đầy đủ; có bản nháp phần kỹ thuật đã làm. |

## 6. Lịch chi tiết tuần 2

| Ngày | Hà | Nhật | Phong | Phước | Đầu ra chung cuối ngày |
| --- | --- | --- | --- | --- | --- |
| 8 | Test quyền tạo, mở và thu hồi chia sẻ theo chính sách đã chọn. | Ghép cấp khóa ghi chú cho người nhận; kiểm tra giải mã trên client nhận. | Ghép thao tác chia sẻ vào giao diện; xử lý xóa ghi chú có link. | Hoàn thành SHARE-02; kiểm tra hết hạn tại server và thu hồi. | Mốc M2: hai client chia sẻ được; link hết hạn/thu hồi không tải được dữ liệu. |
| 9 | Test auth lỗi và quyền sở hữu qua các API. | Test file văn bản, PDF/DOCX; sai khóa, sửa bản mã và kiểm tra dữ liệu server. | Test restart, lỗi file/đường dẫn và kịch bản sử dụng đầy đủ. | Test ranh giới hết hạn, sửa link, thu hồi và vòng đời phiên chia sẻ. | Chạy đủ nhóm test bắt buộc; có log lỗi, bước tái hiện và người nhận sửa. |
| 10 | Sửa lỗi auth; tổng hợp bản báo cáo từ nội dung từng người. | Sửa lỗi crypto; hoàn thiện mô tả và bằng chứng phần mình. | Chạy tích hợp đầy đủ; cập nhật hướng dẫn setup/build/run/test. | Sửa lỗi chia sẻ; chạy lại test bị ảnh hưởng và bổ sung sơ đồ luồng. | Mốc M3: chức năng cơ bản đạt; khóa phạm vi, không thêm tính năng mới. |
| 11 | Tự build/chạy theo hướng dẫn của Phong trên thư mục sạch. | Tự chạy kịch bản DH/link của Phước. | Tự chạy test auth và truy cập chéo của Hà. | Tự chạy test AES/khóa của Nhật. | Người dự phòng nghiệm thu; lỗi còn lại có mức ảnh hưởng và hạn sửa. |
| 12 | Ghép DOCX, rà format và nội dung theo đề; xuất PDF nháp. | Rà mô tả AES/quản lý khóa; xác nhận số liệu và giới hạn. | Kiểm tra phiên bản công cụ, các lệnh và cấu trúc bài nộp. | Rà phần DH/URL, sơ đồ và kết quả test; hỗ trợ kiểm tra mục lục. | Mốc M4: PDF đủ nội dung; code/test/hướng dẫn nhất quán; không còn lỗi chặn demo. |
| 13 | Đọc PDF cuối; kiểm tra bìa, tên/MSSV và bảng đóng góp. | Demo vai người nhận từ client riêng, kiểm tra toàn vẹn file. | Tạo ZIP thử; giải nén ở thư mục mới và làm theo hướng dẫn. | Demo vai người gửi; kiểm tra hết hạn/thu hồi và rà test đóng gói. | Mốc M5: ZIP thử đạt; mọi sửa đổi cuối đã được build và test lại. |
| 14 | Kiểm tra báo cáo cuối và hỗ trợ lỗi phát sinh. | Rà cuối dữ liệu mẫu, khóa/token và log trước đóng gói. | Đóng gói bản cuối; bàn giao cho người nộp đã được nhóm chọn. | Kiểm tra chéo ZIP, kịch bản demo và xác nhận trạng thái nộp cùng người được phân công. | Dự phòng sửa lỗi; có ZIP sẵn sàng nộp, người nộp và người kiểm tra xác nhận rõ ràng. |

Nếu hạn môn học đến trước Ngày 14, điều chỉnh lịch ngay khi biết hạn thực tế. Không mặc định thời điểm đóng cổng là cuối ngày.

## 7. Kế hoạch kiểm thử và nghiệm thu

| Nhóm test | Người chính | Người kiểm tra chéo | Các ca tối thiểu |
| --- | --- | --- | --- |
| Tài khoản và phiên | Hà | Phong | Đăng ký hợp lệ/trùng/sai đầu vào; đăng nhập đúng/sai; token thiếu, bị sửa, hết hạn; yêu cầu không có quyền. |
| Mã hóa và toàn vẹn | Nhật | Phước | File trước và sau giải mã trùng byte; file rỗng theo chính sách; sai khóa; thay đổi bản mã/metadata được xác thực; không lưu nội dung rõ ở server. |
| Quản lý khóa | Nhật | Phước | Khóa riêng từng ghi chú; lưu/lấy lại theo thiết kế; mở lại client; truy cập khóa trái phép bị từ chối; không lộ khóa trong log. |
| Ghi chú và storage | Phong | Hà | Upload/list/download/delete; ID không tồn tại; đoán ID ghi chú người khác; restart giữ trạng thái đã cam kết; xóa ghi chú vô hiệu hóa link liên quan. |
| DH và chia sẻ đầu cuối | Phước | Nhật | Hai client tạo/sử dụng khóa phiên; file nhận giải mã đúng; thiếu/sai khóa và thông điệp bị sửa bị từ chối; kết thúc phiên theo thiết kế. |
| URL tạm thời | Phước | Phong | Link hợp lệ; trước, đúng và sau thời điểm hết hạn; link thu hồi; ID/metadata bị sửa; restart không làm link hết hạn có hiệu lực lại. |
| Toàn hệ thống | Phong điều phối | Cả nhóm | Từ đăng ký đến chia sẻ/giải mã, hết hạn, thu hồi và xóa; chạy từ bản giải nén sạch theo hướng dẫn. |

Đặt các tập tin hỗ trợ kiểm thử trong `project_02_test/`. Mỗi kết quả cần có lệnh chạy, phiên bản công cụ, đầu vào/điều kiện, kết quả mong đợi, kết quả thực tế và mã lỗi nếu có. Sửa module nào phải chạy lại test liên quan và luồng tích hợp bị ảnh hưởng.

URL hết hạn hoặc thu hồi ngăn truy cập tiếp từ server; không coi đó là cơ chế lấy lại bản rõ người nhận đã tải và giải mã trước đó.

## 8. Phân công báo cáo

Chỉ cập nhật [báo cáo DOCX trong project_02_report](../project_02_report/23120037-23120068-23120074-23120154.docx). Giữ format hiện có; không đồng bộ báo cáo vào `docs/`.

| Người | Các mục chịu trách nhiệm theo khung báo cáo hiện tại | Hạn bàn giao |
| --- | --- | --- |
| Hà | Mục 1; 3.1–3.2; 6.2; phần thách thức của xác thực. Tổng hợp bản cuối. | Nháp Ngày 7; hoàn thiện Ngày 10; ghép/xuất PDF Ngày 12. |
| Nhật | Mục 2.4 về khóa; 3.3–3.4; 6.3; phần hạn chế/cải tiến mật mã tương ứng. | Nháp Ngày 7; hoàn thiện Ngày 10; rà cuối Ngày 12. |
| Phong | Mục 2.1–2.3 và sơ đồ kiến trúc ở 2.5; 3.6; mục 4; môi trường/cách chạy test ở 6.1. | Nháp Ngày 7; hoàn thiện Ngày 10; rà lệnh Ngày 12. |
| Phước | Sơ đồ chia sẻ ở 2.5; 3.5; 3.7; 6.4–6.5; phần thách thức của chia sẻ. | Nháp Ngày 8; hoàn thiện Ngày 10; rà cuối Ngày 12. |
| Cả nhóm | 3.8 nếu có kỹ thuật/tối ưu thực tế; mục 5; 6.6–6.7; mục 7–10. Mỗi người gửi nội dung phần mình, Hà tổng hợp. | Nội dung thống nhất Ngày 11; xác nhận bản cuối Ngày 13. |

Không chèn code hoặc ảnh chụp code vào báo cáo. Không bịa công nghệ, đóng góp, số đo, kết quả test hay nguồn tham khảo; chỉ viết đúng phần đã có bằng chứng. Khi thiếu thông tin hoặc phát hiện sai sót, hỏi lại ngay trước khi viết phần liên quan. Bảng đóng góp cuối phản ánh việc thực sự hoàn thành, không sao chép kế hoạch thành kết quả.

## 9. Phối hợp và xử lý chậm tiến độ

- Chốt giờ cập nhật trong Ngày 1. Mỗi lần cập nhật nêu việc đã xong, lỗi đang vướng, việc sẽ bàn giao và người đang chờ.
- Mỗi task bàn giao kèm commit, cách build/test, ca lỗi còn mở và người nghiệm thu. Không đánh dấu hoàn thành chỉ vì module biên dịch được.
- Hà–Phong và Nhật–Phước kiểm tra chéo; khi cần người dự phòng tiếp quản, bàn giao code hiện tại, bước tái hiện lỗi và dữ liệu kiểm thử.
- Nếu APP-01 chưa đạt cuối Ngày 2, cả nhóm ưu tiên môi trường và giao thức để tránh bốn module không ghép được.
- Nếu xác thực hoặc AES chưa đạt cuối Ngày 4, người dự phòng hỗ trợ ngay; giảm việc giao diện và bỏ tính năng mở rộng.
- Nếu vòng đời khóa chưa chốt hoặc SHARE-01 chưa đạt Ngày 5, Nhật và Phước tập trung giải quyết trước khi hoàn thiện URL.
- Nếu chưa đạt M2 cuối Ngày 8, Ngày 9–10 ưu tiên luồng chia sẻ cơ bản; không làm thêm tính năng tùy chọn.
- Từ Ngày 11 chỉ sửa lỗi, làm rõ tài liệu và bổ sung kiểm thử cần thiết; mọi thay đổi ảnh hưởng định dạng/giao thức phải được cả nhóm biết và kiểm tra lại.

## 10. Checklist đóng gói và nộp bài

- [ ] Xác nhận hạn và giờ đóng cổng trên trang môn học; chọn người nộp và người kiểm tra trạng thái nộp.
- [ ] Mã nguồn dùng C++, Rust hoặc Go theo lựa chọn đã chốt; có cấu hình và hướng dẫn build tái hiện được.
- [ ] Hoàn thành đăng ký/đăng nhập, token, mã hóa client, quản lý ghi chú, DH và URL có thời hạn.
- [ ] Người khác trong nhóm giải nén, build, chạy server/client và chạy test theo tài liệu thành công.
- [ ] Bộ test và minh chứng đủ bốn nhóm bắt buộc trong đề; lỗi còn tồn tại được mô tả đúng.
- [ ] Báo cáo DOCX/PDF chỉ cập nhật tại `project_02_report/`; giữ format mẫu, mục lục/số trang đúng, không chứa code.
- [ ] Báo cáo có công nghệ và phiên bản, kiến trúc/sơ đồ, chi tiết cài đặt, thách thức, kiểm thử và cải tiến tương lai.
- [ ] Không đưa mật khẩu, token, khóa riêng, dữ liệu thật hoặc các file build tạm vào ZIP.
- [ ] ZIP tên `23120037-23120068-23120074-23120154.zip`; xác nhận thứ tự MSSV theo danh sách lớp.
- [ ] ZIP chứa `project_02_source/`, `project_02_report/` và `project_02_test/`; bản PDF Lab01 tham khảo, nếu còn, không được nhầm là báo cáo Lab02 cuối.
- [ ] Người nộp lưu xác nhận; người kiểm tra đối chiếu đúng file và trạng thái nộp.

Nguồn yêu cầu: [Lab02.pdf](Lab02.pdf). Kế hoạch điều phối được lưu tại `docs/`; các nội dung báo cáo được thực hiện riêng trong `project_02_report/`.
