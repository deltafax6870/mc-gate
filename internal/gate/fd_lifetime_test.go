package gate

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A broker can retain the accepted TCP file description in an SCM_RIGHTS
// queue. Closing gated's reference alone must not keep a denied flow alive.
func TestStalledBrokerDuplicateCannotKeepGameSocketAlive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stalled.sock")
	ipc, e := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if e != nil {
		t.Fatal(e)
	}
	defer ipc.Close()
	release := make(chan struct{})
	defer close(release)
	go func() {
		c, e := ipc.AcceptUnix()
		if e != nil {
			return
		}
		defer c.Close()
		data := make([]byte, MaxMessage)
		oob := make([]byte, unix.CmsgSpace(16))
		_, on, _, _, e := c.ReadMsgUnix(data, oob)
		if e != nil {
			return
		}
		msgs, _ := unix.ParseSocketControlMessage(oob[:on])
		var fds []int
		for _, m := range msgs {
			fs, e := unix.ParseUnixRights(&m)
			if e == nil {
				fds = append(fds, fs...)
			}
		}
		defer func() {
			for _, fd := range fds {
				unix.Close(fd)
			}
		}()
		<-release
	}()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, _ := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	pk, _ := x509.MarshalPKCS8PrivateKey(key)
	cert, e := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
	if e != nil {
		t.Fatal(e)
	}
	listener, e := ListenTCP("127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	go func() {
		c, e := listener.AcceptTCP()
		if e == nil {
			handleGame(Config{ServerID: "test", GateSocket: path}, c, cert)
		}
	}()
	roots := x509.NewCertPool()
	parsed, _ := x509.ParseCertificate(der)
	roots.AddCert(parsed)
	conn, e := tls.Dial("tcp", listener.Addr().String(), &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13})
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	WriteFrame(conn, Request{Version: 1, Operation: "game.challenge", RequestID: Token(), ServerID: "test", ClientID: "test-client", ContractID: "test-contract"})
	var response Response
	e = ReadFrame(conn, &response)
	if e == nil && response.OK {
		t.Fatal("stalled broker authorized a flow")
	}
	if ne, ok := e.(net.Error); ok && ne.Timeout() {
		t.Fatal("denied TCP socket retained by duplicate descriptor")
	}
	if time.Since(start) > 1500*time.Millisecond {
		t.Fatal("handshake rejection exceeded bounded IPC budget")
	}
}
