package gate

import (
	"crypto/ed25519"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

type fakeFW struct {
	ips                map[netip.Addr]time.Time
	fail               bool
	grants, reconciles int
	after              func()
}

func (f *fakeFW) Grant(ip netip.Addr, e time.Time) error {
	f.grants++
	if f.after != nil {
		f.after()
	}
	if f.fail {
		return errors.New("ACK unknown")
	}
	f.ips[ip] = e
	return nil
}
func (f *fakeFW) Reconcile(m map[netip.Addr]time.Time) error { f.reconciles++; f.ips = m; return nil }

type fixture struct {
	b   *Broker
	fw  *fakeFW
	i   Identity
	key ed25519.PrivateKey
	obs Observation
	now time.Time
	t   *testing.T
}

func setup(t *testing.T) *fixture {
	t.Helper()
	i, e := NewIdentity()
	if e != nil {
		t.Fatal(e)
	}
	k, _ := i.Private()
	p := filepath.Join(t.TempDir(), "registry.json")
	Save(p, Registry{Clients: []Enrollment{{ClientID: i.ClientID, PublicKey: i.PublicKey, Approved: true}}}, 0600)
	fw := &fakeFW{ips: map[netip.Addr]time.Time{}}
	b := NewBroker(Config{ServerID: "test", Registry: p, LeaseSeconds: 120, ChallengeSeconds: 30}, fw)
	f := &fixture{b, fw, i, k, Observation{IP: netip.MustParseAddr("192.0.2.5"), Local: "192.0.2.1:443", Cookie: 5}, time.Now(), t}
	b.now = func() time.Time { return f.now }
	return f
}
func (f *fixture) req(op string) Request {
	return Request{Version: 1, RequestID: Token(), Operation: op, ClientID: f.i.ClientID, ServerID: "test"}
}
func (f *fixture) call(role string, r Request) Response {
	return f.b.Handle(role, r, f.obs, f.now.Add(time.Second))
}
func (f *fixture) proof(r Request, ch Response, op string) Request {
	f.t.Helper()
	if !ch.OK {
		f.t.Fatalf("challenge: %+v", ch)
	}
	data, _ := B64.DecodeString(ch.Transcript)
	if e := ValidateTranscript(data, r, ch.ChallengeID, op); e != nil {
		f.t.Fatal(e)
	}
	r.Operation = op
	r.RequestID = Token()
	r.ChallengeID = ch.ChallengeID
	r.Signature = B64.EncodeToString(ed25519.Sign(f.key, data))
	return r
}
func (f *fixture) lease() Response {
	r := f.req("contract.challenge")
	r.Duration = 120
	ch := f.call("auth", r)
	return f.call("auth", f.proof(r, ch, "contract.request"))
}
func TestContractAndEveryConnectionProof(t *testing.T) {
	f := setup(t)
	l := f.lease()
	if !l.OK {
		t.Fatal(l)
	}
	r := f.req("game.challenge")
	r.ContractID = l.ContractID
	ch := f.call("gate", r)
	proof := f.proof(r, ch, "game.prove")
	if !f.call("gate", proof).OK {
		t.Fatal("valid proof denied")
	}
	if f.call("gate", proof).OK {
		t.Fatal("proof replay accepted")
	}
}
func TestSharedIPDoesNotAuthorizeDifferentIdentity(t *testing.T) {
	f := setup(t)
	l := f.lease()
	other, _ := NewIdentity()
	Save(f.b.Config.Registry, Registry{Clients: []Enrollment{{ClientID: f.i.ClientID, PublicKey: f.i.PublicKey, Approved: true}, {ClientID: other.ClientID, PublicKey: other.PublicKey, Approved: true}}}, 0600)
	r := f.req("game.challenge")
	r.ClientID = other.ClientID
	r.ContractID = l.ContractID
	if f.call("gate", r).OK {
		t.Fatal("same NAT bypass")
	}
}
func TestUnsignedRequestsCannotExhaustEnrolledIdentityRateLimit(t *testing.T) {
	f := setup(t)
	for n := 0; n < 24; n++ {
		r := f.req("contract.challenge")
		r.Duration = 120
		f.obs.IP = netip.MustParseAddr("198.51.100." + strconv.Itoa(n+1))
		ch := f.call("auth", r)
		if !ch.OK {
			t.Fatalf("challenge %d: %+v", n, ch)
		}
		proof := f.proof(r, ch, "contract.request")
		proof.Signature = B64.EncodeToString(make([]byte, ed25519.SignatureSize))
		if f.call("auth", proof).OK {
			t.Fatal("forged signature accepted")
		}
	}
	f.obs.IP = netip.MustParseAddr("192.0.2.5")
	if lease := f.lease(); !lease.OK {
		t.Fatalf("unsigned requests exhausted enrolled identity budget: %+v", lease)
	}
}
func TestConcurrentRefreshOverlap(t *testing.T) {
	f := setup(t)
	first := f.lease()
	second := f.lease()
	third := f.lease()
	if !first.OK || !second.OK || !third.OK {
		t.Fatal("refresh failed")
	}
	r := f.req("game.challenge")
	r.ContractID = second.ContractID
	if !f.call("gate", r).OK {
		t.Fatal("lease refresh invalidated an in-flight connection")
	}
	f.now = f.now.Add(31 * time.Second)
	r = f.req("game.challenge")
	r.ContractID = second.ContractID
	if f.call("gate", r).OK {
		t.Fatal("superseded lease survived overlap")
	}
}
func TestRoleAndDurationAreEnforced(t *testing.T) {
	f := setup(t)
	r := f.req("contract.challenge")
	r.Duration = 121
	if f.call("auth", r).OK {
		t.Fatal("overlong lease")
	}
	r.Duration = 120
	if f.call("gate", r).OK {
		t.Fatal("role bypass")
	}
	ch := f.call("auth", r)
	proof := f.proof(r, ch, "contract.request")
	proof.Duration = 60
	if f.call("auth", proof).OK {
		t.Fatal("duration substitution")
	}
}
func TestConnectionBinding(t *testing.T) {
	f := setup(t)
	l := f.lease()
	r := f.req("game.challenge")
	r.ContractID = l.ContractID
	ch := f.call("gate", r)
	p := f.proof(r, ch, "game.prove")
	f.obs.Cookie++
	if f.call("gate", p).OK {
		t.Fatal("proof moved to another socket")
	}
}
func TestExpiryAndRevocation(t *testing.T) {
	f := setup(t)
	l := f.lease()
	f.now = f.now.Add(121 * time.Second)
	r := f.req("game.challenge")
	r.ContractID = l.ContractID
	if f.call("gate", r).OK {
		t.Fatal("expired lease accepted")
	}
	f = setup(t)
	l = f.lease()
	Save(f.b.Config.Registry, Registry{}, 0600)
	r = f.req("game.challenge")
	r.ContractID = l.ContractID
	if f.call("gate", r).OK {
		t.Fatal("revocation ignored")
	}
}
func TestUnknownFirewallOutcomeNeverMintsLease(t *testing.T) {
	f := setup(t)
	f.fw.fail = true
	if f.lease().OK || len(f.b.leases) != 0 || f.fw.reconciles == 0 {
		t.Fatal("unconfirmed admission minted lease")
	}
}
func TestDeadlineAfterCommitReconciles(t *testing.T) {
	f := setup(t)
	f.fw.after = func() { f.now = f.now.Add(2 * time.Second) }
	if f.lease().OK || len(f.b.leases) != 0 || len(f.fw.ips) != 0 {
		t.Fatal("late admission not rolled back")
	}
}
func TestDisconnectedCallerAfterCommitReconciles(t *testing.T) {
	f := setup(t)
	alive := true
	f.b.peerAlive = func() bool { return alive }
	f.fw.after = func() { alive = false }
	if f.lease().OK || len(f.b.leases) != 0 || len(f.fw.ips) != 0 {
		t.Fatal("disconnected caller received lease")
	}
}
func TestContractRetryDoesNotExtendLease(t *testing.T) {
	f := setup(t)
	r := f.req("contract.challenge")
	r.Duration = 120
	proof := f.proof(r, f.call("auth", r), "contract.request")
	first := f.call("auth", proof)
	f.now = f.now.Add(time.Second)
	second := f.call("auth", proof)
	if first != second || f.fw.grants != 1 {
		t.Fatal("idempotency failure")
	}
}
func TestConsumedBadSignatureAndStrictParser(t *testing.T) {
	f := setup(t)
	r := f.req("contract.challenge")
	r.Duration = 120
	p := f.proof(r, f.call("auth", r), "contract.request")
	p.Signature = B64.EncodeToString(make([]byte, 64))
	if f.call("auth", p).OK {
		t.Fatal("bad signature accepted")
	}
	if _, ok := f.b.challenges[p.ChallengeID]; ok {
		t.Fatal("bad proof did not consume nonce")
	}
	if Strict([]byte(`{"unexpected":true}`), &Request{}) == nil {
		t.Fatal("unknown field accepted")
	}
	os.Chmod(f.b.Config.Registry, 0666)
	if _, e := f.b.key(f.i.ClientID); e == nil {
		t.Fatal("unsafe registry accepted")
	}
}
