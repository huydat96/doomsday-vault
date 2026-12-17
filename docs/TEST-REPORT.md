# Biên bản kỹ thuật Doomsday Vault v0.1.0

## Kiểm thử bổ sung trên Windows x64

Kiểm tra mã nguồn từ gói ZIP của Dot có SHA-256 `8df87d92572957f351921ae16b6ea7b30d92b2f546ef2c3941b5335f9e931b5c`. Biên dịch từ nguồn bằng Go 1.26.12 với `CGO_ENABLED=0`. Chỉ dùng dữ liệu giả.

| Hạng mục | Kết quả |
|---|---|
| Mã nguồn | `go mod verify`, `go vet -mod=readonly ./...` và `go test -count=1 -mod=readonly ./...` đạt. Biên dịch thành công GUI Windows x64 và CLI Linux amd64. SHA-256 của CLI Linux trùng bản Dot. |
| Khôi phục | A, BC/CB, BD/DB và CD/DC đều phục hồi đúng. Một người trong B/C/D, lặp vai trò hoặc sai mật khẩu đều không mở được. |
| Giao diện Windows | `TestWindowsRecovery` chạy với các ô nhập Win32 trong cửa sổ ẩn. Thử A và C rồi B, kiểm tra mật khẩu Unicode, xóa ô mật khẩu, nội dung tệp và đặt lại phiên. |
| Tương thích | `TestOfficialSOPSInterop` với SOPS CLI 3.13.0 đã từ chối B đơn lẻ và khôi phục bằng B+D. |
| Chép và đọc lại | Dùng rclone 1.76.0 với hai cấu hình local và mẫu có tệp 128 MiB. Xác minh bản đọc lại trước khi chép `COMPLETE`, sau đó xác minh lại cả gói. |
| Hủy và thử lại | Chạy riêng `TestOfflineFixture` trên bản đọc lại. Hủy giữa chừng đã dọn thư mục tạm và không tạo đích. Thử lại với C rồi B, SHA-256 của mọi tệp đều khớp. |

**Còn cần kiểm thử** bằng hai tài khoản Google Drive thật và thao tác thủ công với EXE trên máy Windows sạch đã ngắt mạng. Chưa thử trên N100, NAS hoặc với dữ liệu thật. Việc đọc lại qua rclone local chưa xác nhận quyền OAuth hay quyền Viewer.

## Biên bản gốc của Dot trên Linux

**Phạm vi:** cloud riêng của Dot, Linux amd64, chỉ dữ liệu giả. Nhánh cục bộ `dot/v0.1.0` dựa trên `bc5b8e0`; giấy phép MIT giữ nguyên. Không push, merge, tag, GitHub Release, sử dụng máy cá nhân hay hệ thống sản xuất.

## Bằng chứng đã chạy

| Ca nghiệm thu | Môi trường và bằng chứng |
|---|---|
| Pilot **32 MiB** với age + rclone | Chạy thật với hai cấu hình local tách biệt. SHA-256 trước/sau tải khớp, dữ liệu giải mã đúng, marker đặt sau readback. Đây là **mô phỏng vận chuyển Drive**, không phải kiểm thử quyền Google. Hash gốc và log trong [PILOT.md](PILOT.md). |
| Lõi khôi phục | Chạy thật trên Linux: A, BC/CB, BD/DB, CD/DC đều phục hồi cây file đúng SHA-256. B/C/D đơn lẻ, lặp vai trò, mật khẩu sai, pin sai, nhóm trùng người, phiên reset và khóa SOPS ngoài môi trường không mở được gói. |
| Tính toàn vẹn | Kiểm tra file mất/hỏng/tráo gói; thiếu/sai marker; ký sai; đường dẫn traversal, symlink, hardlink, FIFO, xung đột hoa-thường; không ghi đè thư mục đã có. |
| Tương thích SOPS | CLI SOPS upstream 3.13.0 chạy độc lập với JSON escrow của app: B đơn bị từ chối; B+D phục hồi T; age đọc được toàn bộ tar và khớp SHA-256. Binary CLI dùng cho test được kiểm SHA-256 theo manifest upstream. |
| Đầu-cuối qua CLI | Nhập passphrase qua PTY, đóng gói Git giả có commit thật, file Unicode và file 32 MiB, publish/reread qua rclone local, giải mã D→B. Tất cả file khớp SHA-256; Git HEAD khớp và `git fsck --full` PASS. Đã chạy cả bên trong namespace không có mạng. Hai cấu hình và hai đường dẫn reader/writer dùng cùng kho local, không chứng minh ACL độc lập. |
| Mất mạng thật | Linux network namespace chỉ có loopback; không route. Gói 128 MiB cùng thư mục/tệp Unicode và bộ .git giả. Hủy sau khi tệp lớn đã ghi một phần: không còn staging và không có đích. Thử lại C→B: mọi SHA-256 và kích thước khớp. |
| Build và kiểm tra phụ thuộc | Go 1.26.12 (checksum toolchain khớp danh mục Go), `go mod verify`, Go vet Linux/Windows đều đạt. Đã cập nhật các thư viện bị cảnh báo ở lần quét đầu. `govulncheck` ở bản cuối báo 0 theo đường gọi trên cả hai đích; còn 5 cảnh báo cấp package được import nhưng công cụ không thấy đường gọi. Đây không phải kiểm toán bảo mật độc lập. |
| Build Linux/Windows | Linux ELF x86-64 tĩnh; Windows PE32+ x86-64, Windows GUI subsystem. Cross-build/Windows go vet không tương đương chạy EXE trên Windows. Gói demo trong ZIP Windows đã được CLI bản cuối xác minh; chưa qua GUI. |

## Cổng chưa đạt

| Cổng | Trạng thái và bước tiếp theo |
|---|---|
| Drive thật: hai tài khoản, Google Authenticator/OAuth, Viewer đọc độc lập | **BLOCKED.** Cần thư mục Drive thử được duyệt, hai tài khoản và hai cấu hình OAuth cấp quyền riêng. Chạy pilot 32 MiB trước rồi thử publish gói có chữ ký. Không gửi mật khẩu/token qua chat. |
| Khôi phục trên Windows x64 sạch, thực sự offline | **CHƯA CHẠY.** Môi trường được cấp là Linux; không dùng máy cá nhân. Wine/Xvfb không khởi động do môi trường cloud chặn Unix socket. Có gói demo giả và bộ kiểm hash trong Windows ZIP để chạy các ca trong [runbook](RECOVERY.vi.md). |
| NAS, hiệu năng trên N100 8 GB / 256 GB, thử mất điện cứng | **CHƯA CHẠY.** Không truy cập phần cứng/sản xuất. Kết quả hủy giữa luồng trên Linux không phải kiểm thử mất điện. |
| Sẵn sàng sản xuất | **CHƯA.** Cần chốt hai cổng chính Drive/Windows, xác minh hiệu năng dung lượng thực và luyện quy trình với bản sao độc lập; không dùng làm bản backup duy nhất. |

## Bàn giao và tích hợp

- Source ZIP giữ đầy đủ mã, tests, tài liệu Việt/Anh và bản vá `.patch` áp trên `bc5b8e0`.
- Windows ZIP: `DoomsdayVault.exe`, SHA-256, giấy phép/thông báo bên thứ ba, runbook, và thư mục demo giả.
- Linux ZIP: `dv-linux-amd64`, SHA-256, giấy phép/thông báo bên thứ ba, script rclone, runbook. Có thể cần `chmod +x dv-linux-amd64` nếu công cụ giải nén không giữ quyền chạy.

```bash
git fetch origin
git switch -c review/doomsday-vault-v0.1.0 bc5b8e0
git am /path/to/doomsday-vault-v0.1.0.patch
git diff bc5b8e0 --stat
```

Bản vá gốc dành cho nhánh kiểm thử. Các thay đổi sau khi nhận bản vá được ghi trong lịch sử Git.
