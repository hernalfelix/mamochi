package software

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseReg(t *testing.T) {
	out := parseReg([]byte("HKEY_LOCAL_MACHINE\\SOFTWARE\\...\\Uninstall\\7-Zip\r\n    DisplayName    REG_SZ    7-Zip 24.08 (x64)\r\n    DisplayVersion    REG_SZ    24.08\r\n\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\...\\Uninstall\\{GUID}\r\n    DisplayVersion    REG_SZ    1.0\r\n"))
	if len(out) != 1 || out[0].Name != "7-Zip 24.08 (x64)" || out[0].Version != "24.08" {
		t.Fatalf("%+v", out)
	}
}

func TestPlistVersion(t *testing.T) {
	p := filepath.Join(t.TempDir(), "Info.plist")
	_ = os.WriteFile(p, []byte(`<?xml version="1.0"?><plist><dict><key>CFBundleName</key><string>Zoom</string><key>CFBundleShortVersionString</key><string>6.3.1</string></dict></plist>`), 0o644)
	if v := plistVersion(p); v != "6.3.1" {
		t.Fatalf("got %q", v)
	}
}

func TestInventoryHasOS(t *testing.T) {
	inv := Inventory()
	if len(inv) == 0 || inv[0].Name[:4] != "@os:" {
		t.Fatalf("%+v", inv[:1])
	}
}
