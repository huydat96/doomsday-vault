# Pilot 32 MiB: age + rclone

## Kết quả

| Hạng mục | Trạng thái | Phạm vi |
|---|---|---|
| Tạo dữ liệu giả, mã hóa bằng age, chép qua rclone, tải lại, giải mã và so hash | **PASS** | Chạy thật trên Linux cloud; rclone dùng hai cấu hình local và thư mục bên gửi/lưu trữ/bên đọc tách biệt |
| Chỉ xuất bản dấu hoàn tất sau khi đọc lại và khôi phục đúng | **PASS** | Đọc lại cả marker và xác minh SHA-256 của ciphertext |
| Drive thật, OAuth, Google Authenticator và quyền chỉ đọc của tài khoản độc lập | **BLOCKED** | Chưa có thư mục thử đã được duyệt và hai cấu hình OAuth được cấp quyền phù hợp |

Cùng một tiến trình người dùng Linux có thể truy cập các thư mục local. Kết quả không chứng minh phân quyền giữa hai tài khoản Drive, không kiểm thử SOPS hoặc Windows, và không phải phép đo hiệu năng N100. Marker SHA-256 của pilot chỉ mô tả thứ tự vận chuyển, không xác thực nguồn; không thay cho manifest có chữ ký của gói Doomsday Vault.

Lượt chạy **2026-12-16 16:30:47 UTC**, cloud Linux amd64, age **v1.3.1** ([release chính thức](https://github.com/FiloSottile/age/releases/tag/v1.3.1)), rclone **v1.60.1-DEV** (Debian):

```text
mode=local object=dv-pilot-20261216T163047Z-NfG7JDwSit
bytes.plaintext=33554432 bytes.ciphertext=33562808
sha256.source=878492a5f5da0ac2659e6d6938d76f98b47beaf0062b6c089fbf40b1763c33e5
sha256.upload=1b47d778be93ff3478aafd13fc8da8cd65a0c0c4d62a2337882cc7c9235a79de
sha256.readback=1b47d778be93ff3478aafd13fc8da8cd65a0c0c4d62a2337882cc7c9235a79de
sha256.restored=878492a5f5da0ac2659e6d6938d76f98b47beaf0062b6c089fbf40b1763c33e5
payload.age: OK
PASS: age round-trip, rclone readback, and final marker (local)
```

## Chạy lại trên Linux

Cần Bash, GNU coreutils, awk, `age`, `age-keygen` và `rclone` trong PATH. Chạy từ thư mục repo:

```bash
./scripts/pilot.sh
```

Mỗi lượt tạo mới 32 MiB từ nguồn ngẫu nhiên và một khóa giả chỉ dùng cho lượt đó; hash thay đổi giữa các lượt. Script dọn thư mục tạm khi thoát thông thường. Nếu bị SIGKILL hoặc mất điện, dọn thư mục tạm còn lại trên máy thử. Không có dữ liệu thật, danh tính age thật hay cấu hình rclone thật trong lần chạy local.

## Mở chặn và thử Drive thật

1. Dành riêng một thư mục thử trên Drive. Cấp quyền tải lên cho tài khoản gửi, chỉ xem/tải cho một tài khoản **khác** dùng để đọc. Kiểm tra quyền trên Drive; tên remote khác nhau không chứng minh hai tài khoản khác nhau.
2. Trên môi trường cloud thử, dùng `rclone config` với hai tệp có quyền truy cập hạn chế. Writer dùng quyền đủ để tải lên (chỉ trong thư mục thử); reader dùng OAuth scope `drive.readonly` và quyền Viewer trên thư mục. Hoàn tất Google Authenticator trong luồng đăng nhập Google nếu Google yêu cầu. Không đưa token hoặc OTP vào chat, tệp log hay repo.
3. Sau khi được duyệt upload dữ liệu giả vào đúng thư mục, chạy:

   ```bash
   PILOT_WRITE_CONFIG=/path/to/writer.conf \
   PILOT_READ_CONFIG=/path/to/reader.conf \
   PILOT_WRITE_BASE='drive-writer:approved-test-folder' \
   PILOT_READ_BASE='drive-reader:approved-test-folder' \
   ./scripts/pilot.sh --approved-drive
   ```

   Hai đường dẫn rclone có thể khác tên nhưng phải trỏ cùng một thư mục vật lý. Kiểm tra người nhận mở được đúng đối tượng `dv-pilot-…` bằng tài khoản riêng. Script không tự đặt lại quyền hay xóa dữ liệu Drive. Nếu lệnh dừng trước marker, thư mục upload chưa hoàn tất; không dùng để phục hồi.
4. Lưu log không bí mật, ghi rõ ngày, tài khoản theo vai trò (không cần địa chỉ nếu không cần thiết), quyền và kết quả so SHA-256. OAuth/MFA chỉ dùng khi truy cập dịch vụ; lệnh giải mã local không phụ thuộc chúng.
