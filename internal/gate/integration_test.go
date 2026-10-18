package gate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func freeAddr(t *testing.T) string {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	a := l.Addr().String()
	l.Close()
	return a
}
func TestFullTLSIPCAndGatewayFlow(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	pk, _ := x509.MarshalPKCS8PrivateKey(priv)
	os.WriteFile(filepath.Join(dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600)
	os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), 0600)
	identity, _ := NewIdentity()
	Save(filepath.Join(dir, "registry.json"), Registry{Clients: []Enrollment{{ClientID: identity.ClientID, PublicKey: identity.PublicKey, Approved: true}}}, 0600)
	c := Config{ServerID: "integration", AuthListen: freeAddr(t), GateListen: freeAddr(t), AuthSocket: filepath.Join(dir, "auth.sock"), GateSocket: filepath.Join(dir, "gate.sock"), Registry: filepath.Join(dir, "registry.json"), Certificate: filepath.Join(dir, "cert.pem"), TLSKey: filepath.Join(dir, "key.pem"), AuthUID: uint32(os.Getuid()), GateUID: uint32(os.Getuid()), LeaseSeconds: 120, ChallengeSeconds: 30, MaxConnections: 8}
	backend, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer backend.Close()
	c.Backend = backend.Addr().String()
	c.GateCertificate = c.Certificate
	c.GateTLSKey = c.TLSKey
	var dials atomic.Int32
	go func() {
		for {
			n, e := backend.Accept()
			if e != nil {
				return
			}
			dials.Add(1)
			go func() { defer n.Close(); io.Copy(n, n) }()
		}
	}()
	fw := &fakeFW{ips: map[netip.Addr]time.Time{}}
	go ServeBroker(c, fw)
	for _, path := range []string{c.AuthSocket, c.GateSocket} {
		ready := false
		for n := 0; n < 100; n++ {
			if _, e := os.Stat(path); e == nil {
				ready = true
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !ready {
			t.Fatal("broker socket did not start")
		}
	}
	go ServeAuth(c)
	go ServeGate(c)
	certHash := sha256.Sum256(der)
	client, e := NewClient(ClientConfig{ServerID: c.ServerID, AuthURL: "https://" + c.AuthListen, Gateway: c.GateListen, CA: c.Certificate, Duration: 120, GatewayCertSHA256: hex.EncodeToString(certHash[:])}, identity)
	if e != nil {
		t.Fatal(e)
	}
	for _, address := range []string{c.AuthListen, c.GateListen} {
		ready := false
		for n := 0; n < 100; n++ {
			l, e := net.DialTimeout("tcp", address, 20*time.Millisecond)
			if e == nil {
				l.Close()
				ready = true
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !ready {
			t.Fatal("TCP listener did not start")
		}
	}
	// Even an IP admitted by another identity would not suffice.
	raw, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", c.GateListen, client.gameTLS)
	if e != nil {
		t.Fatal(e)
	}
	raw.SetDeadline(time.Now().Add(time.Second))
	r := client.base("game.challenge")
	r.ContractID = "nonexistent"
	WriteFrame(raw, r)
	var denied Response
	if e = ReadFrame(raw, &denied); e != nil || denied.OK {
		t.Fatal("missing lease accepted", denied, e)
	}
	raw.Close()
	if dials.Load() != 0 {
		t.Fatal("backend contacted before authentication")
	}
	conn, e := client.Connect()
	if e != nil {
		t.Fatal(e)
	}
	conn.SetDeadline(time.Now().Add(time.Second))
	conn.Write([]byte("hello"))
	buf := make([]byte, 5)
	if _, e = io.ReadFull(conn, buf); e != nil || string(buf) != "hello" {
		t.Fatal("relay corrupted data", e)
	}
	conn.Close()
	if dials.Load() != 1 {
		t.Fatal("unexpected backend count")
	}
	// Passing a client-side socket with a different local listener is rejected.
	tcp, e := net.DialTCP("tcp4", nil, mustTCP(t, c.AuthListen))
	if e != nil {
		t.Fatal(e)
	}
	defer tcp.Close()
	roleAttempt := client.base("game.challenge")
	roleAttempt.ContractID = "not-used"
	resp, e := IPC(c.AuthSocket, roleAttempt, tcp)
	if e != nil || resp.OK {
		t.Fatal("role operation bypass", resp, e)
	}
}
func mustTCP(t *testing.T, s string) *net.TCPAddr {
	a, e := net.ResolveTCPAddr("tcp4", s)
	if e != nil {
		t.Fatal(e)
	}
	return a
}
func TestFrameAndJSONBounds(t *testing.T) {
	if Strict([]byte(`{"protocol_version":1,"protocol_version":1}`), &Request{}) == nil {
		t.Fatal("duplicate JSON accepted")
	}
	if Strict([]byte(`{"Protocol_version":1}`), &Request{}) == nil {
		t.Fatal("case alias accepted")
	}
	if e := ReadFrame(bytes.NewReader([]byte{0, 0, 32, 1}), &Request{}); e == nil {
		t.Fatal("oversized frame accepted")
	}
}
