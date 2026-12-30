package respond

import (
	"os"
	"path/filepath"
	"testing"
)

func TestQuarantineAndRestore(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "evil.sh")
	if err := os.WriteFile(file, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	v := Vault{Dir: filepath.Join(dir, "vault")}
	r, err := v.Quarantine(file, "test", "file")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("file should be gone from its original place")
	}
	if st, _ := os.Stat(r.Stored); st.Mode().Perm()&0o111 != 0 {
		t.Fatal("quarantined file must not be executable")
	}
	if rs, _ := v.List(); len(rs) != 1 {
		t.Fatalf("expected 1 record, got %d", len(rs))
	}
	if _, err := v.Restore(r.ID); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(file); err != nil || string(b) != "#!/bin/sh\necho hi\n" {
		t.Fatal("restore must bring back the original content")
	}
	if rs, _ := v.List(); len(rs) != 0 {
		t.Fatal("restored item must leave the index")
	}
}

func TestRestoreRefusesToOverwrite(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a")
	os.WriteFile(file, []byte("1"), 0o644)
	v := Vault{Dir: filepath.Join(dir, "vault")}
	r, _ := v.Quarantine(file, "t", "file")
	os.WriteFile(file, []byte("new"), 0o644)
	if _, err := v.Restore(r.ID); err == nil {
		t.Fatal("restore must not overwrite a file that came back")
	}
}

func TestKillRefusesWrongProgram(t *testing.T) {
	if err := Kill(int32(os.Getpid()), "/definitely/not/this"); err == nil {
		t.Fatal("kill must refuse when the exe does not match")
	}
}
