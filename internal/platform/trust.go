package platform

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
)

// Trust manages trust of the netmon CA in the OS certificate store. Installing
// a trusted root always makes the OS show its own authorisation prompt; nothing
// here bypasses it. Methods are implemented per OS.
type Trust struct{ R Runner }

func NewTrust(r Runner) *Trust {
	if r == nil {
		r = ExecRunner{}
	}
	return &Trust{R: r}
}

// CertSHA1 returns the upper-case hex SHA-1 of the first certificate in a PEM file.
func CertSHA1(pemPath string) (string, error) {
	b, err := os.ReadFile(pemPath)
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return "", fmt.Errorf("%s: no PEM block", pemPath)
	}
	if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
		return "", err
	}
	sum := sha1.Sum(blk.Bytes)
	return strings.ToUpper(hex.EncodeToString(sum[:])), nil
}
