// Package certificates manages the local certificate authority used for HTTPS
// inspection. The CA is unique per installation; its private key never leaves
// data/certificates and is stored 0600.
package certificates

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"netmon/internal/platform"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	certFile = "netmon-ca.pem"
	keyFile  = "netmon-ca.key"
)

var ErrNoCA = errors.New("no CA has been generated (run `netmon ca generate`)")

type Authority struct {
	dir     string
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	leafKey *ecdsa.PrivateKey

	mu    sync.Mutex
	cache map[string]*cached
	wait  map[string]*sync.WaitGroup
}

type cached struct {
	c   *tls.Certificate
	exp time.Time
}

func CertPath(dir string) string { return filepath.Join(dir, certFile) }
func KeyPath(dir string) string  { return filepath.Join(dir, keyFile) }

// Exists reports whether a CA is present in dir.
func Exists(dir string) bool {
	_, e1 := os.Stat(CertPath(dir))
	_, e2 := os.Stat(KeyPath(dir))
	return e1 == nil && e2 == nil
}

// Generate creates a new CA, refusing to overwrite an existing one unless force.
func Generate(dir string, force bool) (*Authority, error) {
	if Exists(dir) && !force {
		return nil, fmt.Errorf("a CA already exists in %s (use --force to replace it)", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0o700)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	var rnd [3]byte
	_, _ = rand.Read(rnd[:])
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject: pkix.Name{
			CommonName:   fmt.Sprintf("netmon Local CA (%s %s)", host, hex.EncodeToString(rnd[:])),
			Organization: []string{"netmon local inspection"},
		},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().AddDate(2, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	if err := writeFile(KeyPath(dir), keyPEM, 0o600); err != nil {
		return nil, err
	}
	_ = platform.RestrictToUser(KeyPath(dir)) // NTFS ACL on Windows, chmod 600 elsewhere
	if err := writeFile(CertPath(dir), certPEM, 0o644); err != nil {
		return nil, err
	}
	return Load(dir)
}

func writeFile(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	return n.Add(n, big.NewInt(1))
}

// Load reads the CA from dir and tightens permissions on the private key.
func Load(dir string) (*Authority, error) {
	certPEM, err := os.ReadFile(CertPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoCA
	}
	if err != nil {
		return nil, err
	}
	if fi, err := os.Stat(KeyPath(dir)); err == nil && fi.Mode().Perm()&0o077 != 0 {
		_ = platform.RestrictToUser(KeyPath(dir))
	}
	keyPEM, err := os.ReadFile(KeyPath(dir))
	if err != nil {
		return nil, ErrNoCA
	}
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, errors.New("CA files are not valid PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	lk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Authority{dir: dir, cert: cert, key: key, certPEM: certPEM, leafKey: lk,
		cache: map[string]*cached{}, wait: map[string]*sync.WaitGroup{}}, nil
}

func (a *Authority) Certificate() *x509.Certificate { return a.cert }
func (a *Authority) PEM() []byte                    { return a.certPEM }
func (a *Authority) Path() string                   { return CertPath(a.dir) }
func (a *Authority) Fingerprint() string {
	sum := sha256.Sum256(a.cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}
func (a *Authority) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(a.cert)
	return p
}

// Leaf returns a certificate for host signed by the CA (cached).
func (a *Authority) Leaf(host string) (*tls.Certificate, error) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return nil, errors.New("empty host")
	}
	for {
		a.mu.Lock()
		if c, ok := a.cache[host]; ok && time.Now().Before(c.exp) {
			a.mu.Unlock()
			return c.c, nil
		}
		if wg, ok := a.wait[host]; ok { // another goroutine is minting
			a.mu.Unlock()
			wg.Wait()
			continue
		}
		wg := &sync.WaitGroup{}
		wg.Add(1)
		a.wait[host] = wg
		a.mu.Unlock()

		c, err := a.mint(host)

		a.mu.Lock()
		delete(a.wait, host)
		if err == nil {
			if len(a.cache) >= 4096 {
				for k := range a.cache {
					delete(a.cache, k)
					break
				}
			}
			a.cache[host] = &cached{c, time.Now().Add(6 * 24 * time.Hour)}
		}
		a.mu.Unlock()
		wg.Done()
		return c, err
	}
}

func (a *Authority) mint(host string) (*tls.Certificate, error) {
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: truncate(host, 64), Organization: []string{"netmon local inspection"}},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().AddDate(0, 0, 7),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &a.leafKey.PublicKey, a.key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: crypto.Signer(a.leafKey)}, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Remove deletes the CA files (the Keychain entry must be removed separately).
func Remove(dir string) error {
	var first error
	for _, p := range []string{KeyPath(dir), CertPath(dir)} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) && first == nil {
			first = err
		}
	}
	return first
}
