package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestLabCertificateIdentifiersAndSeparateKeys(t *testing.T) {
	dir := t.TempDir()
	if e := certificate(dir, "127.0.0.1"); e != nil {
		t.Fatal(e)
	}
	parse := func(name string) *x509.Certificate {
		data, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatal(e)
		}
		block, _ := pem.Decode(data)
		c, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	ca := parse("ca.pem")
	auth := parse("server.pem")
	game := parse("gateway.pem")
	if len(ca.SubjectKeyId) == 0 || !bytes.Equal(auth.AuthorityKeyId, ca.SubjectKeyId) || !bytes.Equal(game.AuthorityKeyId, ca.SubjectKeyId) {
		t.Fatal("strict X509 key identifiers missing")
	}
	if bytes.Equal(auth.RawSubjectPublicKeyInfo, game.RawSubjectPublicKeyInfo) {
		t.Fatal("auth and game keys shared")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, e := auth.Verify(x509.VerifyOptions{Roots: roots, DNSName: "127.0.0.1"}); e != nil {
		t.Fatal(e)
	}
}
