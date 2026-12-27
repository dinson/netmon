package certificates

import (
	"crypto/x509"
	"os"
	"runtime"
	"sync"
	"testing"
)

func TestGenerateLoadLeaf(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(dir); err != ErrNoCA {
		t.Fatalf("want ErrNoCA, got %v", err)
	}
	ca, err := Generate(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Generate(dir, false); err == nil {
		t.Fatal("must refuse to overwrite an existing CA")
	}
	if runtime.GOOS != "windows" { // NTFS has no POSIX mode bits; the key is protected by an ACL instead
		fi, _ := os.Stat(KeyPath(dir))
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("key perms %v", fi.Mode().Perm())
		}
		// loosen and reload: must be tightened
		_ = os.Chmod(KeyPath(dir), 0o644)
		if _, err := Load(dir); err != nil {
			t.Fatal(err)
		}
		fi, _ = os.Stat(KeyPath(dir))
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("key perms not tightened: %v", fi.Mode().Perm())
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := ca.Leaf("api.example.com")
			if err != nil {
				t.Error(err)
				return
			}
			leaf, _ := x509.ParseCertificate(c.Certificate[0])
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: ca.Pool(), DNSName: "api.example.com"}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	c, _ := ca.Leaf("127.0.0.1")
	leaf, _ := x509.ParseCertificate(c.Certificate[0])
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: ca.Pool(), DNSName: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
}
