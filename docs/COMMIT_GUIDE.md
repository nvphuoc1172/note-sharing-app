# Quy ước và hướng dẫn commit Lab02

Hướng dẫn dành cho bốn thành viên khi làm ứng dụng chia sẻ ghi chú bằng CLI. Mục tiêu là mỗi commit có nội dung rõ ràng, dễ review, kiểm thử và tìm lại khi xảy ra lỗi.

## Quy tắc dành cho Agent

Sau khi hoàn thành và kiểm tra task, Agent tự stage các thay đổi thuộc task và soạn commit message theo quy ước bên dưới. Agent giữ nguyên các thay đổi và staging không liên quan, rồi bàn giao danh sách file đã stage cùng message đề xuất.

Agent **không tự tạo commit local, amend, thực hiện thao tác tạo/viết lại commit hoặc push lên remote** khi chưa được người dùng yêu cầu rõ ràng cho thao tác đó. Cho phép stage không đồng nghĩa cho phép commit; cho phép commit local không đồng nghĩa cho phép push. Các lệnh commit trong tài liệu là hướng dẫn tham khảo, không phải quyền để Agent tự thực thi.

## 1. Định dạng thông điệp

Dùng [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/):

```text
type(scope): description

body

footer
```

`scope`, `body` và `footer` có thể bỏ. Sau dấu `:` có một khoảng trắng. Dấu `!` trước `:` biểu thị thay đổi phá vỡ tương thích.

### Loại thay đổi

| Type | Dùng khi |
| --- | --- |
| `feat` | Thêm chức năng. |
| `fix` | Sửa lỗi. |
| `docs` | Sửa tài liệu/báo cáo. |
| `test` | Thêm/sửa kiểm thử. |
| `refactor` | Tổ chức code, giữ hành vi. |
| `style` | Định dạng code, giữ hành vi. |
| `perf` | Cải thiện hiệu năng. |
| `build` | Sửa build/phụ thuộc. |
| `ci` | Sửa tự động hóa CI. |
| `chore` | Bảo trì kho. |
| `revert` | Đảo thay đổi trước. |

`feat` và `fix` có nghĩa theo chuẩn; danh sách type mở rộng trên là quy ước dùng trong nhóm. Conventional Commits không bắt buộc toàn bộ danh sách này.

### Scope dùng trong dự án

| Scope | Phạm vi |
| --- | --- |
| `auth` | Tài khoản, mật khẩu, token. |
| `crypto` | AES, định dạng bản mã. |
| `keys` | Lưu trữ và bảo vệ khóa. |
| `sharing` | DH, URL, hết hạn, thu hồi. |
| `notes` | Upload, list, download, delete. |
| `client`, `server`, `cli`, `api` | Thành phần/giao tiếp tương ứng. |
| `report`, `plan`, `git`, `repo` | Báo cáo, kế hoạch, hướng dẫn Git, cấu trúc kho. |

Không dùng tên người làm làm scope. Khi thay đổi nhiều module để hoàn thành một mục tiêu, chọn scope đại diện hoặc bỏ scope.

## 2. Cách viết tiêu đề và phần giải thích

Các quy tắc sau là lựa chọn của nhóm, không phải yêu cầu bắt buộc của Conventional Commits:

- Viết `type` và `scope` bằng chữ thường.
- Dùng tiêu đề tiếng Anh ngắn gọn, bắt đầu phần mô tả bằng động từ như `add`, `fix`, `reject`, `remove`, `update`.
- Giữ toàn bộ dòng tiêu đề trong khoảng tối đa 72 ký tự; không đặt dấu chấm cuối dòng.
- Mô tả thay đổi cụ thể; tránh `update code`, `fix bug`, `done`, `final final`.
- Body có thể viết tiếng Việt: giải thích vấn đề, lý do sửa, ảnh hưởng và cách kiểm tra. Không cần kể lại từng dòng diff.
- Chỉ ghi test đã thực sự chạy. Nếu chưa chạy, nêu rõ lý do khi việc đó ảnh hưởng đến đánh giá thay đổi.

Ví dụ tiêu đề minh họa cho các loại công việc Lab02, không phải danh sách chức năng đã triển khai:

```text
feat(auth): add user registration
feat(crypto): encrypt note files before upload
fix(sharing): reject expired share links
test(keys): cover invalid decryption keys
refactor(server): separate note storage from request handling
docs(report): update Lab02 report outline
docs(plan): confirm CLI scope
build: configure client and server targets
chore(repo): add submission directories
```

Với thay đổi cần giải thích, để một dòng trống sau tiêu đề rồi viết body. Có thể dùng footer `Refs: SHARE-02` để liên hệ task trong [kế hoạch](KE_HOACH_LAB02.md). Đây là mã task nội bộ, không tự tạo hoặc đóng issue trên dịch vụ lưu trữ Git.

### Thay đổi phá vỡ tương thích

Ví dụ thay đổi hợp đồng API:

```text
feat(api)!: require recipient identity for share requests
```

Có thể dùng footer `BREAKING CHANGE: ...` thay dấu `!`, hoặc dùng cả hai. Body nên giải thích bên gọi phải cập nhật gì. [Quy định về breaking changes](https://www.conventionalcommits.org/en/v1.0.0/#specification).

## 3. Một commit nên chứa những gì

Một commit giải quyết **một mục tiêu có thể giải thích và kiểm tra độc lập**, không nhất thiết chỉ sửa một file.

- Sửa một lỗi kèm regression test của lỗi đó có thể nằm trong cùng commit.
- Không ghép sửa token, đổi format báo cáo và dọn thư mục vào một commit.
- Tách việc đổi cấu trúc code khỏi thay đổi hành vi nếu hai việc có thể thực hiện độc lập.
- Khi dùng `perf`, nêu cách đo hoặc cơ sở đánh giá; không ghi phần trăm cải thiện chưa được đo.
- Nếu chỉ sửa font, mục lục hoặc nội dung DOCX, dùng `docs(report)`. `style` dành cho định dạng code.
- Chỉ commit phần việc mình hiểu và chịu trách nhiệm; không vô tình đưa thay đổi đang làm của người khác vào.

## 4. Quy trình commit từ PowerShell

Chạy tại thư mục gốc repository. Các lệnh dưới đây là hướng dẫn thao tác, không được thực thi tự động khi đọc file.

### Bước 1 — Xem trạng thái

```powershell
git status --short
git diff
git diff --cached --name-status
```

`git diff` xem phần chưa stage của các file đã được Git biết đến; file mới chưa stage cần mở đọc riêng. `git diff --cached` xem phần đã stage, kể cả khi chưa có commit đầu tiên. [Tài liệu git diff](https://git-scm.com/docs/git-diff).

### Bước 2 — Kiểm tra thay đổi

Với source, build và chạy test liên quan bằng công cụ nhóm đã chọn. Với tài liệu, kiểm tra nội dung, đường dẫn và định dạng. Hiện dự án chưa chốt lệnh build/test, nên không tự ghi một lệnh hoặc kết quả PASS giả định.

### Bước 3 — Stage đúng phạm vi

Ví dụ chỉ thêm hướng dẫn commit và cập nhật quy tắc contributor:

```powershell
git add -- docs/COMMIT_GUIDE.md AGENTS.md
```

`git add` ghi nhận nội dung tại thời điểm chạy; sửa file sau đó phải add lại. Với file văn bản đã được theo dõi, `git add -p` cho phép chọn từng phần thay đổi. [Tài liệu git add](https://git-scm.com/docs/git-add).

### Bước 4 — Review toàn bộ phần đã stage

```powershell
git diff --cached --name-status
git diff --cached --stat
git diff --cached
git diff --cached --check
```

Kiểm tra tên file, nội dung, whitespace và dữ liệu nhạy cảm. **File được stage từ trước vẫn nằm trong commit**, kể cả khi lệnh add vừa rồi chỉ nhắc hai file. Phải xử lý phạm vi staging xong trước bước tiếp theo. [Nội dung index trong git commit](https://git-scm.com/docs/git-commit#_description).

### Bước 5 — Tạo commit và kiểm tra lại

Chỉ dùng ví dụ sau khi toàn bộ staging đúng với mục tiêu thêm hướng dẫn commit:

```powershell
git commit -m "docs(git): add commit guidelines"
git log -1 --oneline
git show --stat --oneline HEAD
git status --short
```

Nếu cần body nhiều đoạn, dùng `git commit` để mở editor. Không cần push sau mỗi commit; commit lưu lịch sử ở máy, push là thao tác gửi lên remote đã được cấu hình. Chỉ ghi đã chia sẻ với nhóm sau khi thao tác gửi thực sự thành công.

## 5. Commit đầu tiên của repository

Tại thời điểm soạn hướng dẫn, repository chưa có commit và đã có các file được stage. Trước khi tạo commit đầu, xem lại toàn bộ danh sách bằng `git diff --cached --name-status`.

Nếu cùng một mục tiêu khởi tạo dự án, có thể gom `.gitignore`, quy tắc contributor, đề bài, kế hoạch, khung báo cáo và các thư mục nộp bài vào commit:

```text
chore(repo): initialize Lab02 repository
```

Tiêu đề này chỉ phù hợp khi commit thực sự khởi tạo cấu trúc/tài liệu, chưa có tính năng ứng dụng. Những thay đổi tiếp theo tách theo công việc cụ thể. Nếu cập nhật file đã stage trước đó, nhớ stage lại bản mới trước khi commit.

## 6. Sửa nhầm staging hoặc commit

### Stage nhầm file khi đã có commit đầu tiên

```powershell
git restore --staged -- docs/COMMIT_GUIDE.md
```

Lệnh trên bỏ thay đổi của file khỏi staging và giữ nội dung đang sửa trong thư mục làm việc. Mặc định nguồn khôi phục staging là `HEAD`, nên cách này cần commit đầu tiên tồn tại. [Tài liệu git restore](https://git-scm.com/docs/git-restore#_description).

### Viết sai message của commit cuối, chưa chia sẻ

Sau khi kiểm tra đúng commit cần sửa, có thể đổi message mà không đưa thêm nội dung đang stage vào:

```powershell
git commit --amend --only -m "docs(git): clarify staging workflow"
```

Amend tạo commit thay thế và đổi hash. Ví dụ này chỉ áp dụng khi commit đó chưa được push/chia sẻ. [Tùy chọn amend và only](https://git-scm.com/docs/git-commit#Documentation/git-commit.txt---only).

### Commit đã được chia sẻ với nhóm

Thông thường tạo commit sửa tiếp. Nếu cần đảo tác động của commit cũ, dùng `git revert` với hash đã kiểm tra; thao tác này tạo commit mới. Không tự amend, rebase hoặc force-push lịch sử mà đồng đội đang dùng. [Tài liệu git revert](https://git-scm.com/docs/git-revert#_description).

## 7. Lưu ý riêng cho báo cáo và dữ liệu dự án

- Chỉ cập nhật báo cáo tại `project_02_report/`; không tạo thêm bản đồng bộ ở `docs/`.
- DOCX/PDF cần mở kiểm tra trực tiếp trước khi commit; phần mô tả phải nói rõ đã sửa mục nào vì diff nhị phân khó review.
- Ví dụ: `docs(report): revise client-server architecture headings`.
- Tài liệu không được ghi chức năng, đóng góp hay kết quả chưa có bằng chứng. Thiếu hoặc sai thông tin thì hỏi lại trước khi viết phần liên quan.
- Giữ source, test và tài liệu cần thiết; không đưa file thực thi sinh ra, thư mục build, file tạm Word, cơ sở dữ liệu chạy thử hoặc ZIP trung gian vào commit.
- Không commit mật khẩu, token, khóa riêng hoặc ghi chú thật. Dữ liệu test dùng mẫu tổng hợp; trường hợp khóa/seed cố định phải ghi rõ chỉ dùng cho test.

## 8. Checklist trước khi commit

- [ ] Chỉ có các thay đổi phục vụ cùng mục tiêu trong staging.
- [ ] Đã đọc cả thay đổi mới và các file được stage từ trước.
- [ ] Tiêu đề đúng `type(scope): description`, mô tả cụ thể.
- [ ] Đã kiểm tra source/tài liệu phù hợp với thay đổi; không nhận test chưa chạy là đã qua.
- [ ] Không lẫn dữ liệu nhạy cảm, binary build hoặc file tạm.
- [ ] Báo cáo được sửa đúng thư mục, giữ format và không chèn code.
- [ ] Có body giải thích khi thay đổi phức tạp hoặc ảnh hưởng giao thức/dữ liệu.

Hướng dẫn này chưa bổ sung hook hoặc công cụ tự kiểm tra message. Các giới hạn tiêu đề, scope và quy tắc chia commit được nhóm áp dụng khi review; chúng không tự được Git cưỡng chế.
