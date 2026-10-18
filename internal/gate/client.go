package gate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type Client struct {
	Config         ClientConfig
	Identity       Identity
	key            ed25519.PrivateKey
	http           *http.Client
	gameTLS        *tls.Config
	mu             sync.Mutex
	contract       string
	expires, renew time.Time
}

func NewClient(c ClientConfig, i Identity) (*Client, error) {
	if !strings.HasPrefix(c.AuthURL, "https://") || c.Duration < 30 || c.Duration > 14400 {
		return nil, errors.New("invalid HTTPS endpoint or duration")
	}
	key, e := i.Private()
	if e != nil {
		return nil, e
	}
	pem, e := os.ReadFile(c.CA)
	if e != nil {
		return nil, e
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("bad CA")
	}
	if len(c.GatewayCertSHA256) != 64 {
		return nil, errors.New("gateway certificate pin required")
	}
	gt := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, VerifyConnection: func(s tls.ConnectionState) error {
		h := sha256.Sum256(s.PeerCertificates[0].Raw)
		if hex.EncodeToString(h[:]) != c.GatewayCertSHA256 {
			return errors.New("gateway certificate pin mismatch")
		}
		return nil
	}}
	return &Client{Config: c, Identity: i, key: key, gameTLS: gt, http: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}}, nil
}
func (c *Client) base(op string) Request {
	return Request{Version: Version, RequestID: Token(), Operation: op, ClientID: c.Identity.ClientID, ServerID: c.Config.ServerID}
}
func (c *Client) post(path string, r Request) (Response, error) {
	var out Response
	b, _ := json.Marshal(r)
	resp, e := c.http.Post(strings.TrimRight(c.Config.AuthURL, "/")+path, "application/json", bytes.NewReader(b))
	if e != nil {
		return out, e
	}
	defer resp.Body.Close()
	data, e := io.ReadAll(io.LimitReader(resp.Body, MaxMessage+1))
	if e != nil {
		return out, e
	}
	if e = Strict(data, &out); e != nil {
		return out, e
	}
	if resp.StatusCode != 200 || !out.OK {
		return out, fmt.Errorf("authorization failed: %s", out.Error)
	}
	return out, nil
}
func ValidateTranscript(data []byte, r Request, ch string, op string) error {
	in := bytes.NewReader(data)
	fields := make([]string, 10)
	for n := range fields {
		var l uint32
		if binary.Read(in, binary.BigEndian, &l) != nil || l > 2048 || int(l) > in.Len() {
			return errors.New("invalid transcript")
		}
		b := make([]byte, l)
		io.ReadFull(in, b)
		fields[n] = string(b)
	}
	var dur uint32
	if binary.Read(in, binary.BigEndian, &dur) != nil || in.Len() != 0 {
		return errors.New("transcript suffix")
	}
	if fields[0] != "mc-gate/v1" || fields[1] != op || fields[2] != r.ServerID || fields[3] != r.ClientID || fields[4] != r.ContractID || len(fields[5]) < 16 || fields[6] == "" || fields[7] == "" || fields[8] != ch || fields[9] != r.RequestID || dur != uint32(r.Duration) {
		return errors.New("transcript context mismatch")
	}
	return nil
}
func (c *Client) sign(resp Response, r Request, op string) (string, error) {
	b, e := B64.DecodeString(resp.Transcript)
	if e != nil {
		return "", e
	}
	if e = ValidateTranscript(b, r, resp.ChallengeID, op); e != nil {
		return "", e
	}
	return B64.EncodeToString(ed25519.Sign(c.key, b)), nil
}
func (c *Client) Contract() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if now.Before(c.renew) {
		return c.contract, nil
	}
	r := c.base("contract.challenge")
	r.Duration = c.Config.Duration
	ch, e := c.post("/v1/challenges", r)
	if e != nil {
		if now.Before(c.expires) {
			return c.contract, nil
		}
		return "", e
	}
	sig, e := c.sign(ch, r, "contract.request")
	if e != nil {
		return "", e
	}
	r.Operation = "contract.request"
	r.RequestID = Token()
	r.ChallengeID = ch.ChallengeID
	r.Signature = sig
	result, e := c.post("/v1/contracts", r)
	if e != nil {
		if now.Before(c.expires) {
			return c.contract, nil
		}
		return "", e
	}
	if result.Duration < 30 || result.Duration > c.Config.Duration || result.RenewAfter < 1 || result.RenewAfter >= result.Duration {
		return "", errors.New("bad lease policy")
	}
	c.contract = result.ContractID
	c.expires = now.Add(time.Duration(result.Duration) * time.Second)
	c.renew = now.Add(time.Duration(result.RenewAfter) * time.Second)
	return c.contract, nil
}
func (c *Client) Connect() (net.Conn, error) {
	id, e := c.Contract()
	if e != nil {
		return nil, e
	}
	conn, e := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", c.Config.Gateway, c.gameTLS)
	if e != nil {
		c.invalidate()
		return nil, e
	}
	ok := false
	defer func() {
		if !ok {
			c.invalidate()
			conn.Close()
		}
	}()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	r := c.base("game.challenge")
	r.ContractID = id
	if e = WriteFrame(conn, r); e != nil {
		return nil, e
	}
	var ch Response
	if e = ReadFrame(conn, &ch); e != nil {
		return nil, e
	}
	if !ch.OK {
		return nil, errors.New(ch.Error)
	}
	sig, e := c.sign(ch, r, "game.prove")
	if e != nil {
		return nil, e
	}
	r.Operation = "game.prove"
	r.RequestID = Token()
	r.ChallengeID = ch.ChallengeID
	r.Signature = sig
	if e = WriteFrame(conn, r); e != nil {
		return nil, e
	}
	var result Response
	if e = ReadFrame(conn, &result); e != nil {
		return nil, e
	}
	if !result.OK {
		return nil, errors.New(result.Error)
	}
	conn.SetDeadline(time.Time{})
	ok = true
	return conn, nil
}
func (c *Client) invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.contract = ""
	c.renew = time.Time{}
	c.expires = time.Time{}
}
func (c *Client) Proxy(listen string) error {
	addr, e := net.ResolveTCPAddr("tcp4", listen)
	if e != nil || !addr.IP.IsLoopback() {
		return errors.New("client proxy must bind loopback")
	}
	l, e := net.ListenTCP("tcp4", addr)
	if e != nil {
		return e
	}
	// Jitter is per-client; renewal is independent of gameplay and retains the
	// previous valid lease on transient errors.
	go func() {
		for {
			interval := time.Duration(c.Config.Duration/8) * time.Second
			if interval > 15*time.Second {
				interval = 15 * time.Second
			}
			if interval < time.Second {
				interval = time.Second
			}
			time.Sleep(interval + time.Duration(c.Identity.ClientID[0]%4)*interval/16)
			c.Contract()
		}
	}()
	sem := make(chan struct{}, 16)
	for {
		tcp, e := l.AcceptTCP()
		if e != nil {
			return e
		}
		select {
		case sem <- struct{}{}:
			go func() {
				defer func() { <-sem }()
				defer tcp.Close()
				backend, e := c.Connect()
				if e != nil {
					return
				}
				defer backend.Close()
				Relay(tcp, backend)
			}()
		default:
			tcp.Close()
		}
	}
}
func Probe(c *Client) error {
	conn, e := c.Connect()
	if e != nil {
		return e
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	variable := func(n int) []byte {
		var out []byte
		for {
			b := byte(n & 127)
			n >>= 7
			if n != 0 {
				b |= 128
			}
			out = append(out, b)
			if n == 0 {
				return out
			}
		}
	}
	host := c.Config.ProtectedHost
	packet := []byte{0}
	packet = append(packet, variable(775)...)
	packet = append(packet, variable(len(host))...)
	packet = append(packet, []byte(host)...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(c.Config.ProtectedPort))
	packet = append(packet, p[:]...)
	packet = append(packet, 1)
	if _, e = conn.Write(append(append(variable(len(packet)), packet...), 1, 0)); e != nil {
		return e
	}
	readVar := func() (int, error) {
		v := 0
		for shift := 0; shift < 35; shift += 7 {
			var b [1]byte
			if _, e := io.ReadFull(conn, b[:]); e != nil {
				return 0, e
			}
			v |= int(b[0]&127) << shift
			if b[0] < 128 {
				return v, nil
			}
		}
		return 0, errors.New("bad VarInt")
	}
	n, e := readVar()
	if e != nil || n > 1<<20 {
		return errors.New("bad Minecraft status")
	}
	id, e := readVar()
	if e != nil || id != 0 {
		return errors.New("bad status ID")
	}
	n, e = readVar()
	if e != nil || n > 1<<20 {
		return errors.New("bad status length")
	}
	data := make([]byte, n)
	_, e = io.ReadFull(conn, data)
	if e != nil {
		return e
	}
	var out map[string]any
	if json.Unmarshal(data, &out) != nil {
		return errors.New("invalid status JSON")
	}
	fmt.Println(string(data))
	return nil
}
