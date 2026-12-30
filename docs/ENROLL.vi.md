# Hướng dẫn người giữ khóa (Windows x64) — v0.1.1

**Mục đích:** Mỗi người tự tạo một khóa riêng cho vai trò được giao (A, B, C hoặc D).
Không cần mạng, tài khoản Google, dòng lệnh hay gói sao lưu để tạo khóa.

## Chuẩn bị

- Nhận đúng bản `DoomsdayVault.exe` và SHA-256 của EXE qua một kênh tin cậy
  độc lập. Không chạy EXE chưa xác minh. Bản thử nghiệm chưa ký Authenticode;
  nếu Windows cảnh báo, dừng và nhờ quản trị xác minh, không tự tắt bảo vệ.
- Trong PowerShell, tại thư mục chứa EXE, dùng
  `Get-FileHash -Algorithm SHA256 -LiteralPath .\DoomsdayVault.exe`.
  Đối chiếu toàn bộ 64 ký tự với SHA-256 đã nhận độc lập.
- Chỉ dùng máy mình tin cậy; chọn thư mục riêng tư trên ổ cục bộ.
  Không chọn ổ mạng, thư mục chia sẻ hoặc đồng bộ tự động lên đám mây.
  Không tạo khóa qua phiên điều khiển từ xa mà người khác có thể quan sát.

## Tạo khóa

1. Mở EXE. Bấm **Tạo khóa** ở màn hình khôi phục.
2. Chủ động chọn vai trò được giao trong ô **Chọn vai trò**. Không có vai trò
   mặc định; chưa chọn thì không thể tạo khóa. Mỗi người chỉ tạo khóa cho
   vai trò của mình. A có thể khôi phục một mình, nên không chọn A nếu được
   giao vai trò B, C hoặc D.
3. Nhập mật khẩu mới, nhập lại. Chỉ ký tự ASCII in được, gồm chữ không dấu,
   số, khoảng trắng và dấu câu ASCII (U+0020–U+007E), từ 12 đến 1024 ký tự.
   Ưu tiên ít nhất **24 ký tự được tạo ngẫu nhiên độc lập** hoặc các từ
   ASCII chọn ngẫu nhiên. Không dùng lại mật khẩu tài khoản. Nếu cảnh báo
   mật khẩu ngắn/lặp, nên chọn mật khẩu mới. Không mặc định mật khẩu dài là mạnh.
   Mật khẩu cũ có dấu của v0.1.0 vẫn dùng được khi mở khóa.
4. Bấm **Chọn tệp…**, chọn thư mục đã có sẵn và giữ đúng tên
   `A.wrap.json`, `B.wrap.json`, `C.wrap.json` hoặc `D.wrap.json`.
   Chương trình không ghi đè tệp có sẵn.
5. Bấm **Tạo khóa**, đợi thông báo đã lưu và mở lại khóa thành công.
   Nếu có lỗi, không gửi hoặc sử dụng tệp cho đến khi kiểm tra được nó.
6. Ghi nhận ba thông tin công khai hiển thị:
   - Vai trò.
   - Fingerprint khóa công khai: SHA-256 của chuỗi recipient age chuẩn,
     không có ký tự xuống dòng.
   - SHA-256 của chính tệp wrap (kiểm tra nguyên vẹn tệp được chuyển).
7. Qua một kênh riêng được phép, chuyển **chỉ tệp wrap đã mã hóa** cho quản trị
   máy sao lưu. Qua kênh độc lập, đã xác thực người nhận, đối chiếu vai trò
   và cả hai mã SHA-256, ví dụ đọc qua điện thoại. SHA-256 không thay cho xác
   thực người gửi. Không gửi mật khẩu, không đăng tệp wrap thật công khai,
   không gửi các thông tin này vào repo.
8. Giữ mật khẩu riêng, an toàn, không cho người khác biết. Giữ một bản wrap
   đã mã hóa ở nơi được phép, riêng với mật khẩu. Nếu mất mật khẩu, không có
   cơ chế đặt lại giúp mở khóa cũ. Quản trị chỉ sử dụng registry đã được cả
   bốn người xác minh. Việc một wrap mở được không chứng minh nó đã được
   đưa vào gói sao lưu.

## Tự kiểm tra khóa (tùy chọn; không cần gói)

Nhận `dv-windows-amd64.exe` và xác minh SHA-256 độc lập giống bước trên.
Mở PowerShell tại thư mục chứa EXE. Ví dụ:

```powershell
.\dv-windows-amd64.exe check-wrap --wrap "C:\Vault\A.wrap.json"
```

Nhập mật khẩu tại màn hình hỏi mật khẩu; ký tự không hiện ra.
Khi thành công, đối chiếu vai trò, fingerprint và SHA-256 với ghi nhận lúc tạo.
Mật khẩu cũ Unicode vẫn được dùng nguyên byte, không đổi chuẩn Unicode.
Nếu khóa không mở được, kiểm tra đường dẫn, đúng vai trò/tệp và mật khẩu.
Không thử gửi khóa hoặc mật khẩu cho người khác để họ mở giúp.

Có thể thay GUI bằng CLI tương tác nếu đã quen PowerShell:

```powershell
.\dv-windows-amd64.exe enroll --role A --out "C:\Vault\A.wrap.json"
```

Các lệnh Linux có cú pháp tương tự với `dv-linux-amd64`.
Không đưa mật khẩu vào tham số, biến môi trường, file, pipe, log hay ảnh chụp.
Không sao chép mật khẩu vào clipboard nếu có thể tránh.

## Nếu đổi khóa, mất khóa hoặc nghi bị lộ

Báo cho quản trị qua kênh đã xác thực. Tạo khóa mới chỉ ở máy tin cậy,
đối chiếu lại toàn bộ registry và thử mở gói mới trước khi thay quy trình.
Đổi mật khẩu/khóa mới không làm mất khả năng mở các gói cũ bằng mật khẩu cũ.
Xem [SECURITY.md](../SECURITY.md) và [quy trình khôi phục](RECOVERY.vi.md).
