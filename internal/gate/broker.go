package gate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"
)

type Firewall interface {
	Grant(netip.Addr, time.Time) error
	Reconcile(map[netip.Addr]time.Time) error
}
type Observation struct {
	IP     netip.Addr
	Local  string
	Cookie uint64
}
type challenge struct {
	Request    Request
	Role       string
	Obs        Observation
	Expires    time.Time
	Transcript []byte
}
type lease struct {
	ClientID string
	IP       netip.Addr
	Expires  time.Time
}
type outcome struct {
	Digest   [32]byte
	Response Response
	Expires  time.Time
}
type bucket struct {
	Tokens float64
	Last   time.Time
}
type Broker struct {
	Config     Config
	Firewall   Firewall
	challenges map[string]challenge
	leases     map[string]lease
	outcomes   map[string]outcome
	rates      map[string]bucket
	now        func() time.Time
	peerAlive  func() bool
}

func NewBroker(c Config, f Firewall) *Broker {
	return &Broker{Config: c, Firewall: f, challenges: map[string]challenge{}, leases: map[string]lease{}, outcomes: map[string]outcome{}, rates: map[string]bucket{}, now: time.Now}
}
func fail(s string) Response { return Response{Error: s} }
func (b *Broker) keys() (map[string]ed25519.PublicKey, error) {
	st, e := os.Stat(b.Config.Registry)
	if e != nil {
		return nil, e
	}
	if st.Mode().Perm()&0022 != 0 {
		return nil, errors.New("registry writable by group/other")
	}
	// Registry can be larger than one wire packet, but remains bounded.
	if st.Size() > 1<<20 {
		return nil, errors.New("registry too large")
	}
	data, e := os.ReadFile(b.Config.Registry)
	if e != nil {
		return nil, e
	}
	var r Registry
	if e = json.Unmarshal(data, &r); e != nil {
		return nil, e
	}
	keys := map[string]ed25519.PublicKey{}
	for _, k := range r.Clients {
		if k.Approved {
			p, e := B64.DecodeString(k.PublicKey)
			if e == nil && len(p) == ed25519.PublicKeySize {
				keys[k.ClientID] = ed25519.PublicKey(p)
			}
		}
	}
	return keys, nil
}
func (b *Broker) key(id string) (ed25519.PublicKey, error) {
	keys, e := b.keys()
	if e != nil {
		return nil, e
	}
	key, ok := keys[id]
	if !ok {
		return nil, errors.New("not enrolled")
	}
	return key, nil
}
func (b *Broker) clean(now time.Time) {
	for k, v := range b.challenges {
		if !now.Before(v.Expires) {
			delete(b.challenges, k)
		}
	}
	for k, v := range b.leases {
		if !now.Before(v.Expires) {
			delete(b.leases, k)
		}
	}
	for k, v := range b.outcomes {
		if !now.Before(v.Expires) {
			delete(b.outcomes, k)
		}
	}
	for k, v := range b.rates {
		if now.Sub(v.Last) > time.Minute {
			delete(b.rates, k)
		}
	}
}
func (b *Broker) limited(k string, now time.Time) bool {
	x, ok := b.rates[k]
	if !ok {
		x = bucket{Tokens: 20, Last: now}
	}
	x.Tokens += now.Sub(x.Last).Seconds() * 2
	if x.Tokens > 20 {
		x.Tokens = 20
	}
	x.Last = now
	if x.Tokens < 1 {
		b.rates[k] = x
		return true
	}
	x.Tokens--
	b.rates[k] = x
	return false
}
func (b *Broker) liveIPs(now time.Time) map[netip.Addr]time.Time {
	ips := map[netip.Addr]time.Time{}
	keys, e := b.keys()
	if e != nil {
		return ips
	}
	for _, l := range b.leases {
		if now.Before(l.Expires) {
			if _, ok := keys[l.ClientID]; ok {
				if l.Expires.After(ips[l.IP]) {
					ips[l.IP] = l.Expires
				}
			}
		}
	}
	return ips
}

// Handle is called by ONE bounded broker worker; no authd-supplied deadline can
// extend budget. Leases and consumed nonces intentionally do not survive restart.
func (b *Broker) Handle(role string, r Request, obs Observation, deadline time.Time) Response {
	now := b.now()
	if role == "auth" {
		obs.Cookie = 0
	}
	b.clean(now)
	if !now.Before(deadline) {
		return fail("deadline exceeded")
	}
	if b.peerAlive != nil && !b.peerAlive() {
		return fail("caller disconnected")
	}
	if r.Version != Version || r.ServerID != b.Config.ServerID || len(r.ClientID) < 8 || len(r.ClientID) > 128 || len(r.RequestID) < 8 || len(r.RequestID) > 128 || len(r.ContractID) > 128 || len(r.ChallengeID) > 128 || len(r.Signature) > 128 || !obs.IP.IsValid() {
		return fail("invalid request")
	}
	if (role == "auth" && (r.Operation != "contract.challenge" && r.Operation != "contract.request")) || (role == "gate" && (r.Operation != "game.challenge" && r.Operation != "game.prove")) {
		return fail("operation not allowed")
	}
	if role != "auth" && role != "gate" {
		return fail("unknown role")
	}
	raw, _ := json.Marshal(r)
	h := sha256.Sum256(append(append(raw, []byte(role+obs.IP.String())...), []byte(obs.Local)...))
	cacheKey := role + ":" + r.RequestID
	if b.limited(role+":"+obs.IP.String(), now) {
		return fail("rate limited")
	}
	pub, e := b.key(r.ClientID)
	if e != nil {
		return fail("identity denied")
	}
	if v, ok := b.outcomes[cacheKey]; ok && role == "auth" {
		if v.Digest == h {
			return v.Response
		}
		return fail("request ID reused")
	}
	if len(b.rates) > 8192 || len(b.leases) >= 4096 || len(b.outcomes) >= 8192 {
		return fail("capacity exceeded")
	}
	if r.Operation == "contract.challenge" || r.Operation == "game.challenge" {
		if len(b.challenges) >= 4096 {
			return fail("challenge capacity exceeded")
		}
		if role == "auth" && (r.Duration < 30 || r.Duration > b.Config.LeaseSeconds) {
			return fail("duration denied")
		}
		if role == "gate" {
			l, ok := b.leases[r.ContractID]
			if !ok || l.ClientID != r.ClientID || l.IP != obs.IP || !now.Before(l.Expires) {
				return fail("contract denied")
			}
		}
		id := Token()
		nonce := Token()
		op := "contract.request"
		if role == "gate" {
			op = "game.prove"
		}
		t := Transcript(op, r.ServerID, r.ClientID, r.ContractID, nonce, obs.IP.String(), fmt.Sprintf("%s#%d", obs.Local, obs.Cookie), id, r.RequestID, r.Duration)
		b.challenges[id] = challenge{r, role, obs, now.Add(time.Duration(b.Config.ChallengeSeconds) * time.Second), t}
		return Response{OK: true, ChallengeID: id, Transcript: B64.EncodeToString(t)}
	}
	ch, ok := b.challenges[r.ChallengeID]
	if !ok || ch.Role != role || ch.Obs != obs || !now.Before(ch.Expires) || ch.Request.ClientID != r.ClientID || ch.Request.ServerID != r.ServerID || ch.Request.ContractID != r.ContractID || ch.Request.Duration != r.Duration {
		return fail("challenge denied")
	}
	// Every proof attempt consumes the challenge, even if its signature is bad.
	delete(b.challenges, r.ChallengeID)
	sig, e := B64.DecodeString(r.Signature)
	if e != nil || !ed25519.Verify(pub, ch.Transcript, sig) {
		return fail("signature denied")
	}
	// Identity budgets are consumed only by authenticated operations. Otherwise
	// anyone who knows a client ID could exhaust that client's bucket before
	// proving possession of its private key.
	if b.limited("key:"+r.ClientID, now) {
		return fail("rate limited")
	}
	if !b.now().Before(deadline) {
		return fail("deadline exceeded")
	}
	if b.peerAlive != nil && !b.peerAlive() {
		return fail("caller disconnected")
	}
	if role == "gate" {
		l, ok := b.leases[r.ContractID]
		if !ok || l.ClientID != r.ClientID || l.IP != obs.IP || !b.now().Before(l.Expires) {
			return fail("contract denied")
		}
		resp := Response{OK: true}
		return resp
	}
	// Bound outstanding leases per identity. Keep the old lease valid until the
	// replacement firewall update has been acknowledged and new lease committed.
	var old []string
	for id, l := range b.leases {
		if l.ClientID == r.ClientID {
			old = append(old, id)
		}
	}
	if len(old) >= 8 {
		return fail("identity lease capacity exceeded")
	}
	expiry := now.Add(time.Duration(r.Duration) * time.Second)
	if e = b.Firewall.Grant(obs.IP, expiry); e != nil {
		// An ACK timeout can be ambiguous: reconstruct kernel admission from the
		// authoritative ledger before reporting failure. No lease is minted here.
		_ = b.Firewall.Reconcile(b.liveIPs(b.now()))
		return fail("firewall update unconfirmed")
	}
	if !b.now().Before(deadline) || (b.peerAlive != nil && !b.peerAlive()) {
		_ = b.Firewall.Reconcile(b.liveIPs(b.now()))
		return fail("deadline exceeded")
	}
	id := Token()
	b.leases[id] = lease{r.ClientID, obs.IP, expiry}
	for _, id := range old {
		l := b.leases[id]
		grace := now.Add(30 * time.Second)
		if l.Expires.After(grace) {
			l.Expires = grace
			b.leases[id] = l
		}
	}
	resp := Response{OK: true, ContractID: id, Duration: r.Duration, RenewAfter: r.Duration * 3 / 4}
	b.outcomes[cacheKey] = outcome{h, resp, expiry}
	return resp
}
