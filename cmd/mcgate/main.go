package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"example.org/mcgate/internal/gate"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if e := run(); e != nil {
		log.Fatal(e)
	}
}
func run() error {
	if len(os.Args) < 2 {
		return errors.New("usage: mcgate broker|authd|gated|keygen|enroll|revoke|cert|proxy|probe|relay")
	}
	cmd := os.Args[1]
	f := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfg := f.String("config", "config.local.json", "configuration JSON")
	identity := f.String("identity", "identity.json", "private identity file (keygen/client), public enrollment file (enroll)")
	registry := f.String("registry", "registry.json", "admin registry file")
	clientID := f.String("client-id", "", "client ID to revoke")
	out := f.String("out", ".local/tls", "certificate output directory")
	host := f.String("host", "localhost", "TLS hostname or IP address")
	listen := f.String("listen", "127.0.0.1:52768", "loopback proxy or private relay listen address")
	backend := f.String("backend", "", "private TCP relay backend")
	socket := f.String("socket", "", "diagnostic Unix socket")
	f.Parse(os.Args[2:])
	switch cmd {
	case "keygen":
		if _, e := os.Stat(*identity); !os.IsNotExist(e) {
			return errors.New("identity already exists")
		}
		i, e := gate.NewIdentity()
		if e != nil {
			return e
		}
		if e = gate.Save(*identity, i, 0600); e != nil {
			return e
		}
		i.PrivateKey = ""
		if e = gate.Save(*identity+".public.json", i, 0600); e != nil {
			return e
		}
		fmt.Println("Enrollment file:", *identity+".public.json")
		return nil
	case "enroll", "revoke":
		r := gate.Registry{}
		if e := gate.Load(*registry, &r); e != nil && !os.IsNotExist(e) {
			return e
		}
		if cmd == "enroll" {
			var i gate.Identity
			if e := gate.Load(*identity, &i); e != nil {
				return e
			}
			if i.PrivateKey != "" {
				return errors.New("use the public enrollment file, not a private identity")
			}
			p, e := gate.B64.DecodeString(i.PublicKey)
			if e != nil || len(p) != 32 {
				return errors.New("invalid public key")
			}
			for _, old := range r.Clients {
				if old.ClientID == i.ClientID {
					return errors.New("identity already enrolled")
				}
			}
			r.Clients = append(r.Clients, gate.Enrollment{ClientID: i.ClientID, PublicKey: i.PublicKey, Approved: true})
			fmt.Println("Approved key", gate.Fingerprint(ed25519.PublicKey(p)))
		} else {
			found := false
			for n := range r.Clients {
				if r.Clients[n].ClientID == *clientID {
					r.Clients[n].Approved = false
					found = true
				}
			}
			if !found {
				return errors.New("unknown client ID")
			}
		}
		return gate.Save(*registry, r, 0600)
	case "cert":
		return certificate(*out, *host)
	case "ipc-denial":
		return gate.ProbeIPCDenial(*socket)
	case "proxy", "probe", "security-probe":
		var c gate.ClientConfig
		var i gate.Identity
		if e := gate.Load(*cfg, &c); e != nil {
			return e
		}
		if !filepath.IsAbs(c.CA) {
			c.CA = filepath.Join(filepath.Dir(*cfg), c.CA)
		}
		if e := gate.Load(*identity, &i); e != nil {
			return e
		}
		client, e := gate.NewClient(c, i)
		if e != nil {
			return e
		}
		if cmd == "probe" {
			return gate.Probe(client)
		}
		if cmd == "security-probe" {
			return gate.SecurityProbe(client)
		}
		return client.Proxy(*listen)
	case "relay":
		if *backend == "" {
			return errors.New("backend required")
		}
		return gate.ServeRelay(*listen, *backend)
	case "broker", "authd", "gated":
		var c gate.Config
		if e := gate.Load(*cfg, &c); e != nil {
			return e
		}
		if e := c.Validate(); e != nil {
			return e
		}
		switch cmd {
		case "broker":
			p, e := gate.ConfigPort(c.GateListen)
			if e != nil {
				return e
			}
			fw, e := gate.NewNFT(p, c.AuthUID, c.GateUID, c.Backend)
			if e != nil {
				return e
			}
			return gate.ServeBroker(c, fw)
		case "authd":
			return gate.ServeAuth(c)
		default:
			return gate.ServeGate(c)
		}
	}
	return errors.New("unknown command")
}
func certificate(dir, host string) error {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	if _, e := os.Stat(filepath.Join(dir, "ca.pem")); !os.IsNotExist(e) {
		return errors.New("certificate files already exist")
	}
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	now := time.Now()
	serial := func() *big.Int { x, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128)); return x }
	ca := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "MC Gate local test CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caID := sha256.Sum256(pub)
	ca.SubjectKeyId = caID[:20]
	ca.AuthorityKeyId = ca.SubjectKeyId
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, pub, priv)
	if e != nil {
		return e
	}
	capem := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	leafPub, leafPriv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	leaf := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "MC Gate lab"}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(0, 0, 30), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost", "mcgate.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	leaf.AuthorityKeyId = ca.SubjectKeyId
	leafID := sha256.Sum256(leafPub)
	leaf.SubjectKeyId = leafID[:20]
	if ip := net.ParseIP(host); ip != nil {
		leaf.IPAddresses = append(leaf.IPAddresses, ip)
	} else {
		leaf.DNSNames = append(leaf.DNSNames, host)
	}
	leafDER, e := x509.CreateCertificate(rand.Reader, leaf, ca, leafPub, priv)
	if e != nil {
		return e
	}
	pk, e := x509.MarshalPKCS8PrivateKey(leafPriv)
	if e != nil {
		return e
	}
	caKey, _ := x509.MarshalPKCS8PrivateKey(priv)
	gatePub, gatePriv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	leaf.SerialNumber = serial()
	gateID := sha256.Sum256(gatePub)
	leaf.SubjectKeyId = gateID[:20]
	gateDER, e := x509.CreateCertificate(rand.Reader, leaf, ca, gatePub, priv)
	if e != nil {
		return e
	}
	gateKey, _ := x509.MarshalPKCS8PrivateKey(gatePriv)
	for name, data := range map[string][]byte{"ca.pem": capem, "server.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), "server.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), "ca.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: caKey}), "gateway.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: gateDER}), "gateway.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: gateKey})} {
		if e = os.WriteFile(filepath.Join(dir, name), data, 0600); e != nil {
			return e
		}
	}
	return nil
}
