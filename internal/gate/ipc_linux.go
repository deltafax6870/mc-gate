package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

func Observe(fd int, expected string) (Observation, error) {
	typ, e := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if e != nil || typ != unix.SOCK_STREAM {
		return Observation{}, errors.New("not TCP socket")
	}
	proto, e := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PROTOCOL)
	if e != nil || proto != unix.IPPROTO_TCP {
		return Observation{}, errors.New("not TCP")
	}
	// Only sockets in this network namespace count as observations.
	own, e := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if e != nil {
		return Observation{}, e
	}
	defer unix.Close(own)
	a, e := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	if e != nil {
		return Observation{}, e
	}
	b, e := unix.GetsockoptUint64(own, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	if e != nil || a != b {
		return Observation{}, errors.New("socket namespace mismatch")
	}
	peer, e := unix.Getpeername(fd)
	if e != nil {
		return Observation{}, e
	}
	local, e := unix.Getsockname(fd)
	if e != nil {
		return Observation{}, e
	}
	endpoint := func(s unix.Sockaddr) (netip.AddrPort, error) {
		switch v := s.(type) {
		case *unix.SockaddrInet4:
			return netip.AddrPortFrom(netip.AddrFrom4(v.Addr), uint16(v.Port)), nil
		case *unix.SockaddrInet6:
			return netip.AddrPortFrom(netip.AddrFrom16(v.Addr).Unmap(), uint16(v.Port)), nil
		}
		return netip.AddrPort{}, errors.New("unsupported address")
	}
	p, e := endpoint(peer)
	if e != nil {
		return Observation{}, e
	}
	l, e := endpoint(local)
	if e != nil {
		return Observation{}, e
	}
	host, port, e := net.SplitHostPort(expected)
	if e != nil {
		return Observation{}, e
	}
	n, e := strconv.Atoi(port)
	if e != nil || int(l.Port()) != n {
		return Observation{}, errors.New("listener mismatch")
	}
	if host != "0.0.0.0" && host != "::" && host != l.Addr().String() {
		return Observation{}, errors.New("listener address mismatch")
	}
	cookie, e := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
	if e != nil {
		return Observation{}, e
	}
	return Observation{IP: p.Addr().Unmap(), Local: l.String(), Cookie: cookie}, nil
}
func socketFD(c *net.TCPConn) (int, error) {
	raw, e := c.SyscallConn()
	if e != nil {
		return -1, e
	}
	fd := -1
	var se error
	e = raw.Control(func(n uintptr) { fd, se = unix.FcntlInt(n, unix.F_DUPFD_CLOEXEC, 0) })
	if e != nil {
		return -1, e
	}
	return fd, se
}
func IPC(path string, r Request, tcp *net.TCPConn) (Response, error) {
	var resp Response
	deadline := Deadline()
	dialer := net.Dialer{Timeout: 500 * time.Millisecond}
	nc, e := dialer.Dial("unixpacket", path)
	if e != nil {
		return resp, e
	}
	c := nc.(*net.UnixConn)
	defer c.Close()
	writeDeadline := time.Now().Add(500 * time.Millisecond)
	if deadline.Before(writeDeadline) {
		writeDeadline = deadline
	}
	c.SetWriteDeadline(writeDeadline)
	fd, e := socketFD(tcp)
	if e != nil {
		return resp, e
	}
	defer unix.Close(fd)
	data, e := json.Marshal(r)
	if e != nil || len(data) > MaxMessage {
		return resp, errors.New("bad request")
	}
	if _, _, e = c.WriteMsgUnix(data, unix.UnixRights(fd), nil); e != nil {
		return resp, e
	}
	readDeadline := time.Now().Add(500 * time.Millisecond)
	if deadline.Before(readDeadline) {
		readDeadline = deadline
	}
	c.SetReadDeadline(readDeadline)
	buf := make([]byte, MaxMessage+1)
	n, _, flags, _, e := c.ReadMsgUnix(buf, nil)
	if e != nil {
		return resp, e
	}
	if flags&unix.MSG_TRUNC != 0 || n > MaxMessage {
		return resp, errors.New("oversized IPC reply")
	}
	if e = Strict(buf[:n], &resp); e != nil {
		return resp, e
	}
	return resp, nil
}

type job struct {
	role     string
	r        Request
	obs      Observation
	deadline time.Time
	reply    chan Response
	alive    func() bool
}

func ServeBroker(c Config, f Firewall) error {
	b := NewBroker(c, f)
	jobs := make(chan job, 64)
	fatal := make(chan error, 2)
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case j := <-jobs:
				budget := time.Now().Add(250 * time.Millisecond)
				if j.deadline.Before(budget) {
					budget = j.deadline
				}
				b.peerAlive = j.alive
				resp := b.Handle(j.role, j.r, j.obs, budget)
				op := j.r.Operation
				switch op {
				case "contract.challenge", "contract.request", "game.challenge", "game.prove":
				default:
					op = "invalid"
				}
				log.Printf("decision role=%s operation=%q allowed=%t reason=%q", j.role, op, resp.OK, resp.Error)
				j.reply <- resp
			case <-ticker.C:
				now := time.Now()
				b.clean(now)
				if e := f.Reconcile(b.liveIPs(now)); e != nil {
					log.Print("firewall reconciliation failed; gate still verifies ledger")
				}
			}
		}
	}()
	for _, role := range []string{"auth", "gate"} {
		path := c.AuthSocket
		uid := c.AuthUID
		listen := c.AuthListen
		if role == "gate" {
			path = c.GateSocket
			uid = c.GateUID
			listen = c.GateListen
		}
		_ = os.Remove(path)
		l, e := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
		if e != nil {
			return e
		}
		if e = os.Chmod(path, 0660); e != nil {
			return e
		}
		go func(role, listen string, uid uint32, l *net.UnixListener) {
			sem := make(chan struct{}, 64)
			for {
				conn, e := l.AcceptUnix()
				if e != nil {
					fatal <- e
					return
				}
				select {
				case sem <- struct{}{}:
					go func() { defer func() { <-sem }(); serveIPC(conn, role, listen, uid, jobs) }()
				default:
					conn.Close()
				}
			}
		}(role, listen, uid, l)
	}
	log.Print("broker ready (leases cleared on restart)")
	return <-fatal
}
func serveIPC(c *net.UnixConn, role, listen string, uid uint32, jobs chan<- job) {
	defer c.Close()
	deadline := Deadline()
	c.SetDeadline(deadline)
	raw, e := c.SyscallConn()
	if e != nil {
		return
	}
	var cred *unix.Ucred
	raw.Control(func(fd uintptr) { cred, e = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if e != nil || cred == nil || cred.Uid != uid {
		return
	}
	buf := make([]byte, MaxMessage+1)
	oob := make([]byte, unix.CmsgSpace(4*4))
	n, on, flags, _, e := c.ReadMsgUnix(buf, oob)
	if e != nil {
		return
	}
	var fds []int
	cms, e := unix.ParseSocketControlMessage(oob[:on])
	if e != nil {
		return
	}
	for _, m := range cms {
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
	respond := func(resp Response) { data, _ := json.Marshal(resp); c.Write(data) }
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n > MaxMessage || len(fds) != 1 {
		respond(fail("invalid descriptor packet"))
		return
	}
	var r Request
	if Strict(buf[:n], &r) != nil {
		respond(fail("invalid JSON"))
		return
	}
	obs, e := Observe(fds[0], listen)
	if e != nil {
		respond(fail("invalid socket provenance"))
		return
	}
	alive := func() bool {
		rc, e := c.SyscallConn()
		if e != nil {
			return false
		}
		ok := false
		err := rc.Control(func(fd uintptr) {
			fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLRDHUP}}
			_, e := unix.Poll(fds, 0)
			ok = e == nil && fds[0].Revents&(unix.POLLHUP|unix.POLLRDHUP|unix.POLLERR|unix.POLLNVAL) == 0
		})
		return err == nil && ok
	}
	j := job{role, r, obs, deadline, make(chan Response, 1), alive}
	select {
	case jobs <- j:
	default:
		respond(fail("broker busy"))
		return
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case resp := <-j.reply:
		respond(resp)
	case <-timer.C:
		respond(fail("broker deadline exceeded"))
	}
}
func ListenTCP(addr string) (*net.TCPListener, error) {
	a, e := net.ResolveTCPAddr("tcp4", addr)
	if e != nil {
		return nil, e
	}
	return net.ListenTCP("tcp4", a)
}
func ConfigPort(addr string) (uint16, error) {
	_, p, e := net.SplitHostPort(addr)
	if e != nil {
		return 0, e
	}
	n, e := strconv.ParseUint(p, 10, 16)
	if n == 0 {
		return 0, fmt.Errorf("invalid port")
	}
	return uint16(n), e
}
