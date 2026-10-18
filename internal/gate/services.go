package gate

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"
)

type connKey struct{}

func ServeAuth(c Config) error {
	cert, e := tls.LoadX509KeyPair(c.Certificate, c.TLSKey)
	if e != nil {
		return e
	}
	l, e := ListenTCP(c.AuthListen)
	if e != nil {
		return e
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		reject := func(code int, msg string) { w.WriteHeader(code); json.NewEncoder(w).Encode(fail(msg)) }
		if r.Method != "POST" || (r.URL.Path != "/v1/challenges" && r.URL.Path != "/v1/contracts") {
			reject(404, "not found")
			return
		}
		body, e := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxMessage))
		if e != nil {
			reject(413, "body too large")
			return
		}
		var req Request
		if Strict(body, &req) != nil {
			reject(400, "invalid JSON")
			return
		}
		if (r.URL.Path == "/v1/challenges" && req.Operation != "contract.challenge") || (r.URL.Path == "/v1/contracts" && req.Operation != "contract.request") {
			reject(400, "operation mismatch")
			return
		}
		tcp, ok := r.Context().Value(connKey{}).(*net.TCPConn)
		if !ok {
			reject(503, "socket unavailable")
			return
		}
		resp, e := IPC(c.AuthSocket, req, tcp)
		if e != nil {
			reject(503, "broker unavailable")
			return
		}
		if !resp.OK {
			reject(403, resp.Error)
			return
		}
		json.NewEncoder(w).Encode(resp)
	})
	srv := http.Server{Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192,
		ConnContext: func(ctx context.Context, n net.Conn) context.Context {
			if t, ok := n.(*tls.Conn); ok {
				if tcp := underlyingTCP(t.NetConn()); tcp != nil {
					return context.WithValue(ctx, connKey{}, tcp)
				}
			}
			return ctx
		},
	}
	log.Print("authd ready")
	return srv.Serve(tls.NewListener(&limitListener{Listener: l, max: c.MaxConnections}, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}))
}

type limitListener struct {
	net.Listener
	mu          sync.Mutex
	active, max int
}
type countedConn struct {
	net.Conn
	once sync.Once
	done func()
}

func (c *countedConn) Close() error {
	if tcp := underlyingTCP(c.Conn); tcp != nil {
		tcp.CloseRead()
		tcp.CloseWrite()
	}
	e := c.Conn.Close()
	c.once.Do(c.done)
	return e
}
func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, e := l.Listener.Accept()
		if e != nil {
			return nil, e
		}
		l.mu.Lock()
		if l.active >= l.max {
			l.mu.Unlock()
			c.Close()
			continue
		}
		l.active++
		l.mu.Unlock()
		return &countedConn{Conn: c, done: func() { l.mu.Lock(); l.active--; l.mu.Unlock() }}, nil
	}
}

// limitListener wraps connections, so TLS's NetConn may be countedConn.
func underlyingTCP(c net.Conn) *net.TCPConn {
	switch x := c.(type) {
	case *net.TCPConn:
		return x
	case *countedConn:
		return underlyingTCP(x.Conn)
	}
	return nil
}
func ServeGate(c Config) error {
	cert, e := tls.LoadX509KeyPair(c.GateCertificate, c.GateTLSKey)
	if e != nil {
		return e
	}
	l, e := ListenTCP(c.GateListen)
	if e != nil {
		return e
	}
	sem := make(chan struct{}, c.MaxConnections)
	log.Print("gated ready")
	for {
		tcp, e := l.AcceptTCP()
		if e != nil {
			return e
		}
		select {
		case sem <- struct{}{}:
			go func() { defer func() { <-sem }(); handleGame(c, tcp, cert) }()
		default:
			tcp.Close()
		}
	}
}
func handleGame(c Config, tcp *net.TCPConn, cert tls.Certificate) {
	// Shutdown terminates TCP even while a broker's SCM_RIGHTS duplicate remains.
	defer func() { tcp.CloseRead(); tcp.CloseWrite(); tcp.Close() }()
	tcp.SetDeadline(time.Now().Add(5 * time.Second))
	wire := tls.Server(tcp, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if wire.Handshake() != nil {
		return
	}
	var init Request
	reject := func(s string) {
		e := WriteFrame(wire, fail(s))
		log.Printf("game handshake denied reason=%q reply_error=%v", s, e)
	}
	if ReadFrame(wire, &init) != nil || init.Operation != "game.challenge" {
		return
	}
	if init.ServerID != c.ServerID || init.Signature != "" || init.ChallengeID != "" || init.Duration != 0 {
		reject("invalid init")
		return
	}
	resp, e := IPC(c.GateSocket, init, tcp)
	if e != nil || !resp.OK {
		log.Printf("game challenge unavailable: %v", e)
		reject("authorization unavailable")
		return
	}
	if WriteFrame(wire, resp) != nil {
		return
	}
	var proof Request
	if ReadFrame(wire, &proof) != nil {
		return
	}
	if proof.Operation != "game.prove" || proof.ClientID != init.ClientID || proof.ServerID != init.ServerID || proof.ContractID != init.ContractID || proof.ChallengeID != resp.ChallengeID || proof.Duration != 0 {
		reject("proof context mismatch")
		return
	}
	result, e := IPC(c.GateSocket, proof, tcp)
	if e != nil || !result.OK {
		reject("connection denied")
		return
	}
	// This is the first and only backend dial: never dial on an admitted IP alone.
	backend, e := net.DialTimeout("tcp", c.Backend, 2*time.Second)
	if e != nil {
		reject("backend unavailable")
		return
	}
	defer backend.Close()
	if WriteFrame(wire, Response{OK: true}) != nil {
		return
	}
	tcp.SetDeadline(time.Time{})
	Relay(wire, backend)
}
func Relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if t, ok := dst.(interface{ CloseWrite() error }); ok {
			t.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	// A peer that half-closes cannot retain the other side indefinitely.
	a.SetDeadline(time.Now().Add(30 * time.Second))
	b.SetDeadline(time.Now().Add(30 * time.Second))
	<-done
}
func ServeRelay(listen, backend string) error {
	l, e := ListenTCP(listen)
	if e != nil {
		return e
	}
	sem := make(chan struct{}, 256)
	for {
		c, e := l.AcceptTCP()
		if e != nil {
			return e
		}
		select {
		case sem <- struct{}{}:
			go func() {
				defer func() { <-sem }()
				defer c.Close()
				b, e := net.DialTimeout("tcp", backend, 2*time.Second)
				if e != nil {
					return
				}
				defer b.Close()
				Relay(c, b)
			}()
		default:
			c.Close()
		}
	}
}
