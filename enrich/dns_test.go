package enrich

import (
	"context"
	"net"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeDNS answers each query with what answer returns for its type.
func fakeDNS(t *testing.T, answer func(dnsmessage.Type) (dnsmessage.RCode, dnsmessage.ResourceBody)) *net.Resolver {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
				continue
			}
			q := m.Questions[0]
			rcode, body := answer(q.Type)
			reply := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: m.ID, Response: true, RecursionAvailable: true, RCode: rcode},
				Questions: m.Questions,
			}
			if body != nil {
				reply.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class}, Body: body}}
			}
			if out, err := reply.Pack(); err == nil {
				_, _ = pc.WriteTo(out, from)
			}
		}
	}()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
}

func TestEnrichTellsFailedLookupsFromNoRecords(t *testing.T) {
	t.Parallel()
	const domain, ip = "app.example.test", "192.0.2.7"
	ptr := &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName("host.example.test.")}
	all := func(rcode dnsmessage.RCode) func(dnsmessage.Type) (dnsmessage.RCode, dnsmessage.ResourceBody) {
		return func(dnsmessage.Type) (dnsmessage.RCode, dnsmessage.ResourceBody) { return rcode, nil }
	}

	none := fakeDNS(t, all(dnsmessage.RCodeNameError))
	if r, err := enrichDomain(t.Context(), none, domain); err != nil || len(r.Facts) != 0 || !strings.HasPrefix(r.Note, "no records") {
		t.Errorf("name that does not exist: %+v, %v", r, err)
	}
	if r, err := enrichIP(t.Context(), none, ip); err != nil || len(r.Facts) != 0 || !strings.HasPrefix(r.Note, "no records") {
		t.Errorf("address without PTR: %+v, %v", r, err)
	}

	broken := fakeDNS(t, all(dnsmessage.RCodeServerFailure))
	if r, err := enrichDomain(t.Context(), broken, domain); err == nil || !strings.Contains(err.Error(), "MX: ") {
		t.Errorf("server failure: %+v, %v", r, err)
	}
	if r, err := enrichIP(t.Context(), broken, ip); err == nil {
		t.Errorf("server failure for a PTR: %+v", r)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if r, err := enrichDomain(canceled, none, domain); err == nil {
		t.Errorf("lookup that never ran: %+v", r)
	}

	noMX := fakeDNS(t, func(q dnsmessage.Type) (dnsmessage.RCode, dnsmessage.ResourceBody) {
		return map[dnsmessage.Type]dnsmessage.RCode{dnsmessage.TypeMX: dnsmessage.RCodeServerFailure}[q], nil
	})
	if r, err := enrichDomain(t.Context(), noMX, domain); err == nil || !strings.Contains(err.Error(), "MX: ") || strings.Contains(err.Error(), "TXT: ") {
		t.Errorf("no records and one failed lookup: %+v, %v", r, err)
	}

	partial := fakeDNS(t, func(q dnsmessage.Type) (dnsmessage.RCode, dnsmessage.ResourceBody) {
		switch q {
		case dnsmessage.TypeA:
			return dnsmessage.RCodeSuccess, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}}
		case dnsmessage.TypePTR:
			return dnsmessage.RCodeSuccess, ptr
		case dnsmessage.TypeMX:
			return dnsmessage.RCodeServerFailure, nil
		}
		return dnsmessage.RCodeSuccess, nil
	})
	r, err := enrichDomain(t.Context(), partial, domain)
	if err != nil {
		t.Fatal(err)
	}
	var facts []string
	for _, f := range r.Facts {
		facts = append(facts, f.Text)
	}
	if got := strings.Join(facts, ", "); got != "A 192.0.2.7, reverse-dns 192.0.2.7 -> host.example.test" {
		t.Errorf("facts kept = %s", got)
	}
	if !strings.Contains(r.Note, "MX: ") || strings.Contains(r.Note, "TXT: ") || strings.Contains(r.Note, "no records") {
		t.Errorf("note = %q, want it to name the MX lookup only", r.Note)
	}
	if r, err := enrichIP(t.Context(), partial, ip); err != nil || len(r.Facts) != 1 || r.Note != "" {
		t.Errorf("address with a PTR: %+v, %v", r, err)
	}
}

func TestEnrichDomainNamesTheAddressFamilyThatFailed(t *testing.T) {
	t.Parallel()
	a := &dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}}
	aaaa := &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}}
	for _, c := range []struct {
		name, domain string
		fails        dnsmessage.Type
		fact, note   string
	}{
		{"A fails", "app.example.test", dnsmessage.TypeA, "AAAA 2001:db8::1", "absent: A: "},
		{"AAAA fails", "app.example.test", dnsmessage.TypeAAAA, "A 192.0.2.7", "absent: AAAA: "},
		{"both answer", "app.example.test", 0, "A 192.0.2.7", ""},
		{"an address instead of a name", "192.0.2.7", 0, "A 192.0.2.7", ""},
	} {
		r, err := enrichDomain(t.Context(), fakeDNS(t, func(q dnsmessage.Type) (dnsmessage.RCode, dnsmessage.ResourceBody) {
			switch q {
			case c.fails:
				return dnsmessage.RCodeServerFailure, nil
			case dnsmessage.TypeA:
				return dnsmessage.RCodeSuccess, a
			case dnsmessage.TypeAAAA:
				return dnsmessage.RCodeSuccess, aaaa
			}
			return dnsmessage.RCodeSuccess, nil
		}), c.domain)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if len(r.Facts) == 0 || r.Facts[0].Text != c.fact || len(r.Assets) == 0 || !strings.Contains(r.Note, c.note) || (c.note == "") != (r.Note == "") {
			t.Errorf("%s: %+v, want fact %q and a note with %q", c.name, r, c.fact, c.note)
		}
	}
}
