//go:build windows

package main

import (
	"crypto/subtle"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"github.com/huydat96/doomsday-vault/vault"
	"golang.org/x/sys/windows"
)

const (
	idEnrollMode = 120 + iota
	idEnrollRole
	idEnrollPass
	idEnrollRepeat
	idEnrollPath
	idEnrollBrowse
	idEnrollCreate
	idEnrollBack
	idEnrollStatus
)

const (
	esMultiline   = 0x0004
	esReadOnly    = 0x0800
	esAutoVScroll = 0x0040
)

var saveDialog = windows.NewLazySystemDLL("comdlg32.dll").NewProc("GetSaveFileNameW")

// openFileName mirrors OPENFILENAMEW; the dialog only returns a path,
// never opens or overwrites the selected file.
type openFileName struct {
	size                         uint32
	owner, instance              uintptr
	filter, customFilter         *uint16
	maxCustomFilter, filterIndex uint32
	file                         *uint16
	maxFile                      uint32
	fileTitle                    *uint16
	maxFileTitle                 uint32
	initialDir, title            *uint16
	flags                        uint32
	fileOffset, fileExtension    uint16
	defaultExt                   *uint16
	customData, hook             uintptr
	template                     *uint16
	reserved                     uintptr
	reserved2, flagsEx           uint32
}

func (a *app) initEnrollmentControls() {
	// Preserve the recovery screen. Enrollment is a separate view with
	// independent edit fields and no access to unlocked recovery sessions.
	recovery := a.controls
	a.controls = nil
	a.control("STATIC", "TẠO KHÓA CÁ NHÂN (không cần mạng hoặc tài khoản)", 0, 0, 22, 17, 668, 26, 0)
	a.control("STATIC", "Vai trò", 0, 0, 22, 51, 128, 24, 0)
	a.enrollRole = a.control("COMBOBOX", "", wsTabStop|wsVScroll|0x0003, 0, 150, 48, 200, 170, idEnrollRole)
	// Index zero is a prompt, never a valid enrollment role.
	for _, role := range []string{"-- Chọn vai trò --", "A", "B", "C", "D"} {
		p := wide(role)
		native(send, a.enrollRole, cbAddString, 0, uintptr(unsafe.Pointer(p)))
	}
	native(send, a.enrollRole, cbSetCurSel, 0, 0)
	a.control("STATIC", "Mật khẩu mới", 0, 0, 22, 89, 128, 24, 0)
	a.enrollPass = a.control("EDIT", "", wsTabStop|esAutoHScroll|esPassword, wsExClient, 150, 85, 540, 29, idEnrollPass)
	a.control("STATIC", "Nhập lại", 0, 0, 22, 127, 128, 24, 0)
	a.enrollRepeat = a.control("EDIT", "", wsTabStop|esAutoHScroll|esPassword, wsExClient, 150, 123, 540, 29, idEnrollRepeat)
	a.control("STATIC", "Chỉ ASCII in được (không dấu), 12–1024 ký tự. Khuyến nghị ≥24 ký tự ngẫu nhiên.", 0, 0, 22, 161, 668, 42, 0)
	a.control("STATIC", "Nơi lưu khóa", 0, 0, 22, 213, 128, 24, 0)
	a.enrollPath = a.control("EDIT", "", wsTabStop|esAutoHScroll, wsExClient, 150, 208, 405, 29, idEnrollPath)
	a.enrollBrowse = a.control("BUTTON", "Chọn tệp…", wsTabStop, 0, 563, 206, 127, 33, idEnrollBrowse)
	a.control("STATIC", "Chọn thư mục cục bộ riêng tư. Không ghi đè, không chia sẻ mật khẩu.", 0, 0, 22, 249, 668, 26, 0)
	a.enrollBack = a.control("BUTTON", "Về khôi phục", wsTabStop, 0, 22, 282, 140, 33, idEnrollBack)
	a.enrollCreate = a.control("BUTTON", "Tạo khóa", wsTabStop, 0, 563, 282, 127, 33, idEnrollCreate)
	a.enrollStatus = a.control("EDIT", "", wsTabStop|wsVScroll|esMultiline|esReadOnly|esAutoVScroll, wsExClient, 22, 334, 668, 156, idEnrollStatus)
	// Allow one extra character to detect overlong input, not silently truncate
	// it to the accepted maximum. The UTF-16 buffer is wiped after reading.
	for _, ctl := range []uintptr{a.enrollPass, a.enrollRepeat} {
		native(send, ctl, emLimitText, 1025, 0)
	}
	native(send, a.enrollPath, emLimitText, 32760, 0)
	a.enrollmentControls = a.controls
	a.controls = recovery
	for _, ctl := range a.enrollmentControls {
		show.Call(ctl, 0)
	}
}

func (a *app) updateEnrollment(ok bool) {
	for _, ctl := range []uintptr{a.enrollRole, a.enrollPass, a.enrollRepeat,
		a.enrollPath, a.enrollBrowse, a.enrollCreate, a.enrollBack, a.enrollStatus} {
		enabled(ctl, ok && a.enrollMode)
	}
}

func (a *app) switchEnrollment(on bool) {
	clearPassword(a.pass)
	clearPassword(a.enrollPass)
	clearPassword(a.enrollRepeat)
	labelText(a.enrollPath, "")
	labelText(a.enrollStatus, "")
	native(send, a.enrollRole, cbSetCurSel, 0, 0)
	a.enrollMode = on
	for _, ctl := range a.controls {
		if on {
			show.Call(ctl, 0)
		} else {
			show.Call(ctl, 8) // SW_SHOWNA
		}
	}
	for _, ctl := range a.enrollmentControls {
		if on {
			show.Call(ctl, 8)
		} else {
			show.Call(ctl, 0)
		}
	}
	a.update()
	if on {
		a.setStatus("Chọn vai trò đã được giao. Nhập và giữ riêng mật khẩu của bạn.")
		setFocus(a.enrollRole)
	} else {
		a.setStatus("Chưa xác minh gói. Không cần mạng, OTP hay tài khoản sau khi tải gói.")
		setFocus(a.pkg)
	}
}

func (a *app) selectedEnrollRole() string {
	i, _, _ := native(send, a.enrollRole, cbGetCurSel, 0, 0)
	if i < 1 || i > 4 {
		return ""
	}
	return string("ABCD"[i-1])
}

func (a *app) browseWrap() {
	role := a.selectedEnrollRole()
	if role == "" {
		a.setStatus("Chọn vai trò A, B, C hoặc D.")
		return
	}
	file := make([]uint16, 32768)
	copy(file, syscall.StringToUTF16(role+".wrap.json"))
	filter := []uint16{'W', 'r', 'a', 'p', ' ', 'J', 'S', 'O', 'N', 0, '*', '.', 'w', 'r', 'a', 'p', '.', 'j', 's', 'o', 'n', 0, 0}
	title := wide("Chọn nơi lưu tệp khóa")
	ofn := openFileName{
		size:  uint32(unsafe.Sizeof(openFileName{})),
		owner: a.h, filter: &filter[0], filterIndex: 1,
		file: &file[0], maxFile: uint32(len(file)), title: title,
		// OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR |
		// OFN_DONTADDTORECENT | OFN_HIDEREADONLY; never ask to overwrite.
		flags: 0x00080000 | 0x00000800 | 0x00000008 | 0x02000000 | 0x00000004,
	}
	ok, _, _ := native(saveDialog, uintptr(unsafe.Pointer(&ofn)))
	runtime.KeepAlive(file)
	runtime.KeepAlive(filter)
	runtime.KeepAlive(title)
	if ok != 0 {
		labelText(a.enrollPath, syscall.UTF16ToString(file))
	}
}

// Read the original UTF-16 code units so ASCII rejection is independent of
// console code pages and no immutable Go password string is created.
func consumeNewPassword(w uintptr) ([]byte, error) {
	buf := make([]uint16, 1026)
	n := getText(w, buf)
	clearPassword(w)
	defer clear(buf)
	out := make([]byte, n)
	for i, u := range buf[:n] {
		if u < 0x20 || u > 0x7e {
			clear(out)
			return nil, errors.New("new passphrase must be printable ASCII")
		}
		out[i] = byte(u)
	}
	if err := vault.ValidateNewPassphrase(out); err != nil {
		clear(out)
		return nil, err
	}
	return out, nil
}

func (a *app) enrollKey() {
	// Require an explicit role choice even if a valid output path was typed.
	role := a.selectedEnrollRole()
	if role == "" {
		clearPassword(a.enrollPass)
		clearPassword(a.enrollRepeat)
		a.setStatus("Chọn vai trò A, B, C hoặc D trước khi tạo khóa.")
		setFocus(a.enrollRole)
		return
	}
	// Always consume and wipe both fields, including validation failures.
	pass, err := consumeNewPassword(a.enrollPass)
	repeat, err2 := consumeNewPassword(a.enrollRepeat)
	defer clear(repeat)
	if err != nil || err2 != nil {
		clear(pass)
		a.setStatus("Mật khẩu mới chỉ dùng ASCII in được (không dấu), 12–1024 ký tự.")
		setFocus(a.enrollPass)
		return
	}
	if subtle.ConstantTimeCompare(pass, repeat) != 1 {
		clear(pass)
		a.setStatus("Hai mật khẩu không giống nhau. Vui lòng nhập lại.")
		setFocus(a.enrollPass)
		return
	}
	path, local := localPath(ordinaryText(a.enrollPath, 32760))
	if !local || !strings.EqualFold(filepath.Base(path), role+".wrap.json") {
		clear(pass)
		a.setStatus("Chọn vai trò và nơi lưu trên ổ cục bộ với tên " + role + ".wrap.json.")
		return
	}
	// Resolve the parent before rechecking drive type (junctions may redirect).
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		clear(pass)
		a.setStatus("Thư mục cha phải tồn tại.")
		return
	}
	if _, local = localPath(parent); !local {
		clear(pass)
		a.setStatus("Thư mục lưu phải nằm trên ổ cục bộ.")
		return
	}
	path = filepath.Join(parent, role+".wrap.json")
	if vault.WeakNewPassphrase(pass) {
		msg := wide("Mật khẩu ngắn hoặc có mẫu lặp dễ đoán. Khuyến nghị ít nhất 24 ký tự ASCII ngẫu nhiên. Bạn vẫn muốn tạo khóa?")
		title := wide("Cảnh báo mật khẩu")
		answer, _, _ := native(msgBox, a.h, uintptr(unsafe.Pointer(msg)), uintptr(unsafe.Pointer(title)), 0x00000004|0x00000030|0x00000100)
		if answer != 6 { // IDYES
			clear(pass)
			a.setStatus("Đã hủy. Chọn một mật khẩu ngẫu nhiên dài hơn.")
			setFocus(a.enrollPass)
			return
		}
	}
	a.start(jobEnroll, "Đang tạo khóa và mở lại tệp đã lưu để kiểm tra…", func() result {
		defer clear(pass)
		info, err := vault.CreateWrap(path, role, pass)
		return result{kind: jobEnroll, wrap: info, err: err}
	})
}
