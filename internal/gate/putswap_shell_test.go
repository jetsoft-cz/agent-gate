package gate

import (
	"os"
	"path/filepath"
	"testing"
)

// Somebody who can write dest's directory replaces the gate's temporary
// directory between the write and the install by a symbolic link to a
// directory of their own, in which the temporary file's name is a link to a
// victim file. The install must touch neither the victim nor dest (review
// 2026-12-21 A9-1: chown and chmod used to follow such a link).
func TestPutInstallRefusesASwappedTemporary(t *testing.T) {
	for _, v := range shellVariants(t) {
		t.Run(v.name, func(t *testing.T) {
			run := v.handler(t)
			dir := t.TempDir()
			victim := filepath.Join(t.TempDir(), "victim")
			if err := os.WriteFile(victim, []byte("secret\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(dir, "app.conf")
			tmp := putTmpName(dest)
			if _, errOut, c := run(putWriteCmd(tmp), []byte("new\n")); c != 0 {
				t.Fatalf("write: %d %s", c, errOut)
			}
			if st, err := os.Stat(tmp); err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
				t.Fatalf("temporary directory: %v %v", st, err)
			}
			if st, err := os.Stat(filepath.Join(tmp, putTmpFile)); err != nil || st.Mode().Perm() != 0o600 {
				t.Fatalf("temporary file: %v %v", st, err)
			}
			// the swap
			evil := filepath.Join(dir, "evil")
			if err := os.Mkdir(evil, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(victim, filepath.Join(evil, putTmpFile)); err != nil {
				t.Skip("no symbolic links here")
			}
			if err := os.Rename(tmp, tmp+".moved"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(evil, tmp); err != nil {
				t.Fatal(err)
			}
			if _, _, c := run(putInstallCmd(tmp, dest, "0644", "", false), nil); c != installTmp {
				t.Fatalf("install through a link inside the directory: exit %d", c)
			}
			// a directory of the account's own that others can write is refused too
			os.Remove(tmp)
			os.Remove(filepath.Join(evil, putTmpFile))
			os.WriteFile(filepath.Join(evil, putTmpFile), []byte("planted\n"), 0o600)
			os.Chmod(evil, 0o777)
			if err := os.Rename(evil, tmp); err != nil {
				t.Fatal(err)
			}
			if _, _, c := run(putInstallCmd(tmp, dest, "0644", "", false), nil); c != installTmp {
				t.Fatalf("install from a directory open to others: exit %d", c)
			}
			if st, _ := os.Stat(victim); st == nil || st.Mode().Perm() != 0o600 {
				t.Fatalf("the victim's mode changed: %v", st)
			}
			if _, err := os.Lstat(dest); err == nil {
				t.Fatal("dest was written")
			}
			// cleanup leaves what is not the gate's directory alone
			if _, _, c := run(putCleanupCmd(tmp), nil); c != 0 {
				t.Fatalf("cleanup: %d", c)
			}
			if _, err := os.Stat(filepath.Join(tmp, putTmpFile)); err != nil {
				t.Fatal("cleanup removed a file from a directory that is not the gate's")
			}
		})
	}
}
