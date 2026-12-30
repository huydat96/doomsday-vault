//go:build windows

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/huydat96/doomsday-vault/vault"
)

func TestWindowsEnrollment(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	a := &app{dpi: 96, result: make(chan result, 1)}
	a.instance, _, _ = mod.Call(0)
	var err error
	a.h, _, err = native(create, 0, uintptr(unsafe.Pointer(wide("STATIC"))), 0,
		0, 0, 0, 712, 502, 0, 0, a.instance, 0)
	if a.h == 0 {
		t.Fatal(err)
	}
	defer kill.Call(a.h)
	a.initControls()
	defer delObject.Call(a.font)
	defer a.resetSession()
	a.switchEnrollment(true)
	root := t.TempDir()
	dst := filepath.Join(root, "C.wrap.json")
	const pass = "Synthetic-Only-9*G4_W!z+7^u"
	attempt := func(p, q string) {
		t.Helper()
		labelText(a.enrollPass, p)
		labelText(a.enrollRepeat, q)
		a.enrollKey()
		deadline := time.Now().Add(30 * time.Second)
		for a.busy {
			if time.Now().After(deadline) {
				t.Fatal("worker timeout")
			}
			a.finish()
			if a.busy {
				time.Sleep(10 * time.Millisecond)
			}
		}
		if ordinaryText(a.enrollPass, 1026) != "" || ordinaryText(a.enrollRepeat, 1026) != "" {
			t.Fatal("password fields not wiped")
		}
	}
	if a.selectedEnrollRole() != "" {
		t.Fatal("enrollment must start without a selected role")
	}
	// A correctly named, typed A path and matching password must not bypass
	// the explicit role requirement or create a master wrap.
	master := filepath.Join(root, "A.wrap.json")
	labelText(a.enrollPath, master)
	attempt(pass, pass)
	if _, err := os.Stat(master); !os.IsNotExist(err) {
		t.Fatalf("unselected role created master wrap: %v", err)
	}
	if !strings.Contains(ordinaryText(a.enrollStatus, 1024), "Chọn vai trò") {
		t.Fatal("missing role selection warning")
	}
	for i, role := range []string{"A", "B", "C", "D"} {
		native(send, a.enrollRole, cbSetCurSel, uintptr(i+1), 0)
		if got := a.selectedEnrollRole(); got != role {
			t.Fatalf("role mapping: got %q, want %q", got, role)
		}
	}
	native(send, a.enrollRole, cbSetCurSel, 3, 0)
	labelText(a.enrollPath, master)
	attempt(pass, pass)
	if _, err := os.Stat(master); !os.IsNotExist(err) {
		t.Fatalf("mismatched role created master wrap: %v", err)
	}
	labelText(a.enrollPath, dst)
	for _, tc := range []struct{ p, q string }{
		{pass + "ắ", pass + "ắ"}, {pass, pass + "X"},
		{strings.Repeat("x", 1025), strings.Repeat("x", 1025)},
	} {
		attempt(tc.p, tc.q)
		if _, err := os.Stat(dst); !os.IsNotExist(err) {
			t.Fatal("invalid input created wrap")
		}
	}
	attempt(pass, pass)
	info, err := vault.CheckWrap(dst, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	status := ordinaryText(a.enrollStatus, 1024)
	for _, value := range []string{"Vai trò: C", info.RecipientFingerprint, info.SHA256} {
		if !strings.Contains(status, value) {
			t.Fatal("missing displayed verification info")
		}
	}
	attempt(pass, pass)
	again, err := vault.CheckWrap(dst, []byte(pass))
	if err != nil || again != info {
		t.Fatal("existing wrap changed")
	}
	a.switchEnrollment(false)
	if a.enrollMode || a.verified != nil || a.ready {
		t.Fatal("enrollment state leaked into recovery")
	}
	a.switchEnrollment(true)
	if a.selectedEnrollRole() != "" {
		t.Fatal("reopening enrollment retained a role")
	}
}
