package gate

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// No caller can supply a table, set, expression, program, or netlink message.
// Run only inside the dedicated gateway network namespace.
type NFT struct {
	table  *nftables.Table
	v4, v6 *nftables.Set
	ips    map[netip.Addr]time.Time
}

func boundedNFT() *nftables.Conn {
	c, _ := nftables.New(nftables.WithSockOptions(func(n *netlink.Conn) error { return n.SetDeadline(time.Now().Add(200 * time.Millisecond)) }))
	return c
}
func NewNFT(port uint16, authUID, gateUID uint32, backend string) (*NFT, error) {
	backendAddr, e := netip.ParseAddrPort(backend)
	if e != nil || !backendAddr.Addr().Is4() {
		return nil, fmt.Errorf("backend must be a numeric IPv4 address and port")
	}
	n := &NFT{ips: map[netip.Addr]time.Time{}}
	c := boundedNFT()
	tables, e := c.ListTables()
	if e != nil {
		return nil, e
	}
	for _, t := range tables {
		if t.Name == "mc_gate" && t.Family == nftables.TableFamilyINet {
			c.DelTable(t)
		}
	}
	n.table = c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "mc_gate"})
	n.v4 = &nftables.Set{Table: n.table, Name: "authorized_v4", KeyType: nftables.TypeIPAddr, HasTimeout: true, Timeout: 4 * time.Hour}
	n.v6 = &nftables.Set{Table: n.table, Name: "authorized_v6", KeyType: nftables.TypeIP6Addr, HasTimeout: true, Timeout: 4 * time.Hour}
	if e = c.AddSet(n.v4, nil); e != nil {
		return nil, e
	}
	if e = c.AddSet(n.v6, nil); e != nil {
		return nil, e
	}
	chain := c.AddChain(&nftables.Chain{Name: "game_admission", Table: n.table, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter})
	common := func() []expr.Any {
		var p [2]byte
		binary.BigEndian.PutUint16(p[:], port)
		return []expr.Any{&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}}, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: p[:]}}
	}
	established := append(common(), &expr.Ct{Key: expr.CtKeySTATE, Register: 1}, &expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED), Xor: make([]byte, 4)}, &expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 4)}, &expr.Verdict{Kind: expr.VerdictAccept})
	c.AddRule(&nftables.Rule{Table: n.table, Chain: chain, Exprs: established})
	for _, v := range []struct {
		nf             byte
		offset, length uint32
		set            *nftables.Set
	}{{unix.NFPROTO_IPV4, 12, 4, n.v4}, {unix.NFPROTO_IPV6, 8, 16, n.v6}} {
		es := append(common(), &expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{v.nf}}, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: v.offset, Len: v.length}, &expr.Lookup{SourceRegister: 1, SetName: v.set.Name, SetID: v.set.ID}, &expr.Verdict{Kind: expr.VerdictAccept})
		c.AddRule(&nftables.Rule{Table: n.table, Chain: chain, Exprs: es})
	}
	c.AddRule(&nftables.Rule{Table: n.table, Chain: chain, Exprs: append(common(), &expr.Verdict{Kind: expr.VerdictDrop})})
	// The public frontend cannot bypass gated by dialing the backend directly.
	// These restrictions concern ONLY the dedicated service UIDs in this netns.
	out := c.AddChain(&nftables.Chain{Name: "service_egress", Table: n.table, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter})
	uidMatch := func(uid uint32) []expr.Any {
		return []expr.Any{&expr.Meta{Key: expr.MetaKeySKUID, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(uid)}}
	}
	for _, uid := range []uint32{authUID, gateUID} {
		established := append(uidMatch(uid), &expr.Ct{Key: expr.CtKeySTATE, Register: 1}, &expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED), Xor: make([]byte, 4)}, &expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 4)}, &expr.Verdict{Kind: expr.VerdictAccept})
		c.AddRule(&nftables.Rule{Table: n.table, Chain: out, Exprs: established})
	}
	var bp [2]byte
	binary.BigEndian.PutUint16(bp[:], backendAddr.Port())
	allowBackend := append(uidMatch(gateUID), &expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}}, &expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}}, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: backendAddr.Addr().AsSlice()}, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: bp[:]}, &expr.Verdict{Kind: expr.VerdictAccept})
	c.AddRule(&nftables.Rule{Table: n.table, Chain: out, Exprs: allowBackend})
	for _, uid := range []uint32{authUID, gateUID} {
		c.AddRule(&nftables.Rule{Table: n.table, Chain: out, Exprs: append(uidMatch(uid), &expr.Verdict{Kind: expr.VerdictDrop})})
	}
	return n, c.Flush()
}
func (n *NFT) Grant(ip netip.Addr, expiry time.Time) error {
	next := map[netip.Addr]time.Time{}
	for p, e := range n.ips {
		next[p] = e
	}
	if expiry.After(next[ip]) {
		next[ip] = expiry
	}
	return n.Reconcile(next)
}
func (n *NFT) Reconcile(ips map[netip.Addr]time.Time) error {
	c := boundedNFT()
	c.FlushSet(n.v4)
	c.FlushSet(n.v6)
	var a4, a6 []nftables.SetElement
	now := time.Now()
	for ip, e := range ips {
		if !now.Before(e) {
			continue
		}
		el := nftables.SetElement{Key: ip.AsSlice(), Timeout: e.Sub(now)}
		if ip.Is4() {
			a4 = append(a4, el)
		} else {
			a6 = append(a6, el)
		}
	}
	if len(a4) > 0 {
		if e := c.SetAddElements(n.v4, a4); e != nil {
			return e
		}
	}
	if len(a6) > 0 {
		if e := c.SetAddElements(n.v6, a6); e != nil {
			return e
		}
	}
	if e := c.Flush(); e != nil {
		return e
	}
	n.ips = ips
	return nil
}
