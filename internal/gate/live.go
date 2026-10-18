package gate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"time"
)

// SecurityProbe deliberately sends invalid proofs from an already-admitted IP.
// It requires a test identity and should only be run against your own gateway.
func SecurityProbe(c *Client) error {
	lease, e := c.Contract()
	if e != nil {
		return e
	}
	open := func() (net.Conn, error) {
		n, e := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", c.Config.Gateway, c.gameTLS)
		if e == nil {
			n.SetDeadline(time.Now().Add(3 * time.Second))
		}
		return n, e
	}
	initial := func(n net.Conn) (Request, Response, error) {
		r := c.base("game.challenge")
		r.ContractID = lease
		if e := WriteFrame(n, r); e != nil {
			return r, Response{}, e
		}
		var resp Response
		e := ReadFrame(n, &resp)
		return r, resp, e
	}
	// Same source IP, no approved device key, and a stolen contract ID.
	n, e := open()
	if e != nil {
		return e
	}
	r := c.base("game.challenge")
	r.ClientID = Token()
	r.ContractID = lease
	WriteFrame(n, r)
	var denied Response
	e = ReadFrame(n, &denied)
	n.Close()
	if e != nil || denied.OK {
		return errors.New("unenrolled shared-IP client was not rejected")
	}
	fmt.Println("PASS: shared IP and stolen contract do not authorize another identity")
	// Proper lease and nonce, but no private key possession.
	n, e = open()
	if e != nil {
		return e
	}
	r, ch, e := initial(n)
	if e != nil || !ch.OK {
		n.Close()
		return errors.New("challenge setup failed")
	}
	r.Operation = "game.prove"
	r.RequestID = Token()
	r.ChallengeID = ch.ChallengeID
	r.Signature = B64.EncodeToString(make([]byte, ed25519.SignatureSize))
	WriteFrame(n, r)
	e = ReadFrame(n, &denied)
	n.Close()
	if e != nil || denied.OK {
		return errors.New("forged signature was not rejected")
	}
	fmt.Println("PASS: forged signature rejected")
	// A valid proof on one TLS/TCP connection must not work on a new flow.
	n, e = open()
	if e != nil {
		return e
	}
	r, ch, e = initial(n)
	if e != nil || !ch.OK {
		n.Close()
		return errors.New("challenge setup failed")
	}
	sig, e := c.sign(ch, r, "game.prove")
	if e != nil {
		return e
	}
	r.Operation = "game.prove"
	r.RequestID = Token()
	r.ChallengeID = ch.ChallengeID
	r.Signature = sig
	WriteFrame(n, r)
	var accepted Response
	e = ReadFrame(n, &accepted)
	n.Close()
	if e != nil || !accepted.OK {
		return errors.New("valid proof setup failed")
	}
	n, e = open()
	if e != nil {
		return e
	}
	_, newCh, e := initial(n)
	if e != nil || !newCh.OK {
		n.Close()
		return errors.New("replay challenge setup failed")
	}
	WriteFrame(n, r)
	e = ReadFrame(n, &denied)
	n.Close()
	if e != nil || denied.OK {
		return errors.New("proof replay was not rejected")
	}
	fmt.Println("PASS: valid connection proof cannot be replayed on a second flow")
	// No source-address claim is accepted at the public API.
	request := map[string]any{"protocol_version": 1, "request_id": Token(), "operation": "contract.challenge", "client_id": c.Identity.ClientID, "server_id": c.Config.ServerID, "requested_duration_seconds": c.Config.Duration, "ip_addr": "192.0.2.99"}
	data, _ := json.Marshal(request)
	resp, e := c.http.Post(c.Config.AuthURL+"/v1/challenges", "application/json", bytes.NewReader(data))
	if e != nil {
		return e
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 400 {
		return errors.New("claimed IP field was not rejected")
	}
	fmt.Println("PASS: client-supplied source address rejected")
	return nil
}

func ProbeIPCDenial(path string) error {
	d := net.Dialer{Timeout: time.Second}
	c, e := d.Dial("unixpacket", path)
	if e != nil {
		return e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	if _, e = c.Write([]byte(`{"protocol_version":1}`)); e != nil {
		if errors.Is(e, syscall.EPIPE) || errors.Is(e, syscall.ECONNRESET) {
			fmt.Println("PASS: caller UID rejected before request processing")
			return nil
		}
		return e
	}
	var buf [8192]byte
	_, e = c.Read(buf[:])
	if e != io.EOF && !errors.Is(e, syscall.ECONNRESET) {
		return fmt.Errorf("expected peer-credential rejection (EOF), got %v", e)
	}
	fmt.Println("PASS: caller UID rejected before request processing")
	return nil
}
