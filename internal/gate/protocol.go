package gate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"
)

const MaxMessage = 8192
const Version = 1

var B64 = base64.RawURLEncoding

// The same strict bounded envelope is used for IPC, HTTPS, and gateway frames.
// Role-specific dispatch in the broker defines which fields have meaning.
type Request struct {
	Version     int    `json:"protocol_version"`
	RequestID   string `json:"request_id"`
	Operation   string `json:"operation"`
	ClientID    string `json:"client_id"`
	ServerID    string `json:"server_id"`
	ContractID  string `json:"contract_id,omitempty"`
	ChallengeID string `json:"challenge_id,omitempty"`
	Signature   string `json:"signature,omitempty"`
	Duration    int    `json:"requested_duration_seconds,omitempty"`
}
type Response struct {
	OK          bool   `json:"ok"`
	Error       string `json:"error,omitempty"`
	ChallengeID string `json:"challenge_id,omitempty"`
	Transcript  string `json:"transcript,omitempty"`
	ContractID  string `json:"contract_id,omitempty"`
	Duration    int    `json:"duration_seconds,omitempty"`
	RenewAfter  int    `json:"renew_after_seconds,omitempty"`
}
type Config struct {
	ServerID         string `json:"server_id"`
	AuthListen       string `json:"auth_listen"`
	GateListen       string `json:"gate_listen"`
	Backend          string `json:"backend"`
	AuthSocket       string `json:"auth_socket"`
	GateSocket       string `json:"gate_socket"`
	Registry         string `json:"registry"`
	Certificate      string `json:"certificate"`
	TLSKey           string `json:"tls_key"`
	GateCertificate  string `json:"gate_certificate"`
	GateTLSKey       string `json:"gate_tls_key"`
	AuthUID          uint32 `json:"auth_uid"`
	GateUID          uint32 `json:"gate_uid"`
	LeaseSeconds     int    `json:"lease_seconds"`
	ChallengeSeconds int    `json:"challenge_seconds"`
	MaxConnections   int    `json:"max_connections"`
}
type Identity struct {
	ClientID   string `json:"client_id"`
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key_pkcs8,omitempty"`
}
type Enrollment struct {
	ClientID    string `json:"client_id"`
	PublicKey   string `json:"public_key"`
	Approved    bool   `json:"approved"`
	AccountUUID string `json:"minecraft_account_uuid,omitempty"`
}
type Registry struct {
	Clients []Enrollment `json:"clients"`
}
type ClientConfig struct {
	ServerID          string `json:"server_id"`
	ProtectedHost     string `json:"protected_host"`
	ProtectedPort     int    `json:"protected_port"`
	AuthURL           string `json:"auth_url"`
	Gateway           string `json:"gateway"`
	CA                string `json:"ca_file"`
	Duration          int    `json:"duration_seconds"`
	GatewayCertSHA256 string `json:"gateway_certificate_sha256"`
}

func Strict(data []byte, v any) error {
	if len(data) > MaxMessage {
		return errors.New("message too large")
	}
	if e := uniqueJSON(json.NewDecoder(bytes.NewReader(data)), 0); e != nil {
		return e
	}
	// encoding/json otherwise accepts case-insensitive aliases for tagged fields.
	t := reflect.TypeOf(v)
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() == reflect.Struct {
		allowed := map[string]bool{}
		for n := 0; n < t.NumField(); n++ {
			tag := strings.Split(t.Field(n).Tag.Get("json"), ",")[0]
			if tag != "" {
				allowed[tag] = true
			}
		}
		var fields map[string]json.RawMessage
		if e := json.Unmarshal(data, &fields); e != nil {
			return e
		}
		for k := range fields {
			if !allowed[k] {
				return fmt.Errorf("unknown field %s", k)
			}
		}
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return e
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}
func uniqueJSON(d *json.Decoder, depth int) error {
	if depth > 16 {
		return errors.New("JSON nesting limit")
	}
	t, e := d.Token()
	if e != nil {
		return e
	}
	x, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	switch x {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			if e != nil {
				return e
			}
			s, ok := k.(string)
			if !ok || seen[s] {
				return errors.New("duplicate or invalid JSON key")
			}
			seen[s] = true
			if e = uniqueJSON(d, depth+1); e != nil {
				return e
			}
		}
	case '[':
		for d.More() {
			if e = uniqueJSON(d, depth+1); e != nil {
				return e
			}
		}
	default:
		return errors.New("bad JSON delimiter")
	}
	_, e = d.Token()
	return e
}
func Load(path string, v any) error {
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	if _, ok := v.(*Registry); ok {
		if len(b) > 1<<20 {
			return errors.New("registry too large")
		}
		if e = uniqueJSON(json.NewDecoder(bytes.NewReader(b)), 0); e != nil {
			return e
		}
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if e = d.Decode(v); e != nil {
			return e
		}
		if d.Decode(new(any)) != io.EOF {
			return errors.New("trailing registry JSON")
		}
		return nil
	}
	return Strict(b, v)
}
func Save(path string, v any, mode os.FileMode) error {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if e != nil {
		return e
	}
	temporary := f.Name()
	defer os.Remove(temporary)
	if e = f.Chmod(mode); e != nil {
		f.Close()
		return e
	}
	if _, e = f.Write(append(b, '\n')); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = os.Rename(temporary, path); e != nil {
		return e
	}
	dir, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}
func Token() string {
	var b [24]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic(e)
	}
	return B64.EncodeToString(b[:])
}
func Fingerprint(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(s[:])
}
func NewIdentity() (Identity, error) {
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return Identity{}, e
	}
	der, e := x509.MarshalPKCS8PrivateKey(priv)
	if e != nil {
		return Identity{}, e
	}
	return Identity{ClientID: Token(), PublicKey: B64.EncodeToString(pub), PrivateKey: B64.EncodeToString(der)}, nil
}
func (i Identity) Private() (ed25519.PrivateKey, error) {
	b, e := B64.DecodeString(i.PrivateKey)
	if e != nil {
		return nil, e
	}
	k, e := x509.ParsePKCS8PrivateKey(b)
	if e != nil {
		return nil, e
	}
	v, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("not Ed25519")
	}
	if B64.EncodeToString(v.Public().(ed25519.PublicKey)) != i.PublicKey {
		return nil, errors.New("key mismatch")
	}
	return v, nil
}

// Canonical transcript: domain separator + ten unsigned-length-prefixed UTF-8
// strings, then the requested duration as uint32 big endian. Signed verbatim.
func Transcript(op, server, client, contract, nonce, peer, local, challenge, request string, duration int) []byte {
	var b bytes.Buffer
	for _, s := range []string{"mc-gate/v1", op, server, client, contract, nonce, peer, local, challenge, request} {
		binary.Write(&b, binary.BigEndian, uint32(len(s)))
		b.WriteString(s)
	}
	binary.Write(&b, binary.BigEndian, uint32(duration))
	return b.Bytes()
}
func WriteFrame(w io.Writer, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	if len(b) > MaxMessage {
		return errors.New("oversize frame")
	}
	var p [4]byte
	binary.BigEndian.PutUint32(p[:], uint32(len(b)))
	if _, e = w.Write(p[:]); e != nil {
		return e
	}
	_, e = w.Write(b)
	return e
}
func ReadFrame(r io.Reader, v any) error {
	var p [4]byte
	if _, e := io.ReadFull(r, p[:]); e != nil {
		return e
	}
	n := binary.BigEndian.Uint32(p[:])
	if n == 0 || n > MaxMessage {
		return fmt.Errorf("invalid frame size")
	}
	b := make([]byte, n)
	if _, e := io.ReadFull(r, b); e != nil {
		return e
	}
	return Strict(b, v)
}
func (c *Config) Validate() error {
	if c.AuthUID == 0 || c.GateUID == 0 || c.AuthUID == c.GateUID || c.AuthSocket == c.GateSocket || !strings.HasPrefix(c.AuthSocket, "/") || !strings.HasPrefix(c.GateSocket, "/") {
		return errors.New("distinct unprivileged caller UIDs and absolute role sockets required")
	}
	if c.ServerID == "" || len(c.ServerID) > 128 || c.LeaseSeconds < 30 || c.LeaseSeconds > 14400 || c.ChallengeSeconds < 1 || c.ChallengeSeconds > 30 || c.MaxConnections < 1 || c.MaxConnections > 2048 {
		return errors.New("invalid policy")
	}
	return nil
}
func Deadline() time.Time { return time.Now().Add(time.Second) }
