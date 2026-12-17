package netflow

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

type tf struct {
	id, length uint16
	enterprise bool
}

func u16(v uint16) []byte { b := make([]byte, 2); binary.BigEndian.PutUint16(b, v); return b }
func u32(v uint32) []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, v); return b }
func u64(v uint64) []byte { b := make([]byte, 8); binary.BigEndian.PutUint64(b, v); return b }

func ip4(t *testing.T, s string) []byte {
	t.Helper()
	a := netip.MustParseAddr(s)
	if !a.Is4() {
		t.Fatalf("not IPv4: %s", s)
	}
	b := a.As4()
	return b[:]
}

func pad4(b []byte) []byte {
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func makeSet(id uint16, payload []byte) []byte {
	payload = pad4(append([]byte(nil), payload...))
	out := u16(id)
	out = append(out, u16(uint16(4+len(payload)))...)
	return append(out, payload...)
}

// ipfixMessage builds an IPFIX message with template and data sets. A nil
// fields slice omits the template set (useful for template-withdrawal tests).
func ipfixMessage(domain, seq uint32, tmplID uint16, fields []tf, records [][]byte, includeTemplate bool) []byte {
	var body []byte
	if includeTemplate {
		var tb []byte
		tb = append(tb, u16(tmplID)...)
		tb = append(tb, u16(uint16(len(fields)))...)
		for _, f := range fields {
			raw := f.id
			if f.enterprise {
				raw |= 0x8000
			}
			tb = append(tb, u16(raw)...)
			tb = append(tb, u16(f.length)...)
			if f.enterprise {
				tb = append(tb, u32(12345)...)
			}
		}
		body = append(body, makeSet(2, tb)...)
	}
	if len(records) > 0 {
		var db []byte
		for _, r := range records {
			db = append(db, r...)
		}
		body = append(body, makeSet(tmplID, db)...)
	}
	msg := make([]byte, 16)
	binary.BigEndian.PutUint16(msg[0:2], 10)
	binary.BigEndian.PutUint16(msg[2:4], uint16(16+len(body)))
	binary.BigEndian.PutUint32(msg[4:8], 1700000000)
	binary.BigEndian.PutUint32(msg[8:12], seq)
	binary.BigEndian.PutUint32(msg[12:16], domain)
	return append(msg, body...)
}

func v4Record(src, dst string, sport, dport uint16, proto uint8, octets, packets uint32) []byte {
	var b []byte
	b = append(b, ip4Must(src)...)
	b = append(b, ip4Must(dst)...)
	b = append(b, u16(sport)...)
	b = append(b, u16(dport)...)
	b = append(b, proto)
	b = append(b, u32(octets)...)
	b = append(b, u32(packets)...)
	return b
}

func ip4Must(s string) []byte {
	a := netip.MustParseAddr(s).As4()
	return a[:]
}

func v4Fields() []tf {
	return []tf{{8, 4, false}, {12, 4, false}, {7, 2, false}, {11, 2, false}, {4, 1, false}, {1, 4, false}, {2, 4, false}}
}

func TestIPFIXTemplateThenData(t *testing.T) {
	d := NewDecoder()
	const exporter = "192.168.88.1:2055"

	msg := ipfixMessage(7, 1, 256, v4Fields(), nil, true)
	recs, err := d.Decode(msg, exporter)
	if err != nil || len(recs) != 0 {
		t.Fatalf("template decode: recs=%d err=%v", len(recs), err)
	}

	msg = ipfixMessage(7, 2, 256, nil, [][]byte{
		v4Record("203.0.113.10", "192.168.1.50", 443, 50000, 6, 1000, 2),
		v4Record("203.0.113.10", "192.168.1.50", 443, 50000, 6, 500, 1),
		v4Record("198.51.100.7", "192.168.1.50", 53, 41000, 17, 120, 1),
	}, false)
	recs, err = d.Decode(msg, exporter)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 3 {
		t.Fatalf("got %d records, want 3", len(recs))
	}
	r := recs[0]
	if r.SrcAddress.String() != "203.0.113.10" || r.DstAddress.String() != "192.168.1.50" ||
		r.SrcPort != 443 || r.DstPort != 50000 || r.Protocol != 6 || r.Octets != 1000 || r.Packets != 2 || r.DomainID != 7 {
		t.Fatalf("unexpected record: %+v", r)
	}
	if recs[1].Octets != 500 || recs[2].Protocol != 17 || recs[2].Octets != 120 {
		t.Fatalf("unexpected later records: %+v %+v", recs[1], recs[2])
	}

	// Same template id under another observation domain must not use the first template.
	other := ipfixMessage(8, 2, 256, nil, [][]byte{v4Record("203.0.113.10", "192.168.1.50", 443, 50000, 6, 999, 1)}, false)
	recs, err = d.Decode(other, exporter)
	if err != nil || len(recs) != 0 {
		t.Fatalf("domain isolation: recs=%d err=%v", len(recs), err)
	}
	// Another exporter also has its own template namespace.
	recs, err = d.Decode(msg, "192.168.88.2:2055")
	if err != nil || len(recs) != 0 {
		t.Fatalf("exporter isolation: recs=%d err=%v", len(recs), err)
	}
}

func TestIPFIXEightByteCountersEnterpriseAndVariableLength(t *testing.T) {
	d := NewDecoder()
	const exporter = "10.0.0.1:9995"
	fields := []tf{
		{8, 4, false}, {12, 4, false}, {7, 2, false}, {11, 2, false}, {4, 1, false},
		{1, 8, false}, {2, 8, false},
		{999, 4, true},
		{999, 0xffff, false}, // variable-length padding field, placed last
	}
	tmpl := ipfixMessage(1, 10, 300, fields, nil, true)
	if _, err := d.Decode(tmpl, exporter); err != nil {
		t.Fatal(err)
	}
	rec := []byte{}
	rec = append(rec, ip4Must("198.51.100.1")...)
	rec = append(rec, ip4Must("192.168.1.2")...)
	rec = append(rec, u16(8443)...)
	rec = append(rec, u16(40000)...)
	rec = append(rec, 6)
	rec = append(rec, u64(1<<40+7)...)
	rec = append(rec, u64(12)...)
	rec = append(rec, u32(0xdeadbeef)...) // enterprise field: must be skipped
	rec = append(rec, 3, 'a', 'b', 'c')   // variable-length field: 3 bytes
	data := ipfixMessage(1, 11, 300, nil, [][]byte{rec}, false)
	recs, err := d.Decode(data, exporter)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	if recs[0].Octets != 1<<40+7 || recs[0].Packets != 12 || recs[0].SrcPort != 8443 {
		t.Fatalf("unexpected record: %+v", recs[0])
	}

	// Template withdrawal: subsequent data with this id is ignored.
	withdraw := ipfixMessage(1, 12, 300, []tf{}, nil, true)
	if _, err := d.Decode(withdraw, exporter); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	recs, err = d.Decode(data, exporter)
	if err != nil || len(recs) != 0 {
		t.Fatalf("after withdrawal: recs=%d err=%v", len(recs), err)
	}
}

func v9Message(domain, seq uint32, tmplID uint16, fields []tf, records [][]byte, includeTemplate bool) []byte {
	var body []byte
	if includeTemplate {
		var tb []byte
		tb = append(tb, u16(tmplID)...)
		tb = append(tb, u16(uint16(len(fields)))...)
		for _, f := range fields {
			tb = append(tb, u16(f.id)...)
			tb = append(tb, u16(f.length)...)
		}
		body = append(body, makeSet(0, tb)...)
	}
	if len(records) > 0 {
		var db []byte
		for _, r := range records {
			db = append(db, r...)
		}
		body = append(body, makeSet(tmplID, db)...)
	}
	hdr := make([]byte, 20)
	binary.BigEndian.PutUint16(hdr[0:2], 9)
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(records)))
	binary.BigEndian.PutUint32(hdr[4:8], 123456)
	binary.BigEndian.PutUint32(hdr[8:12], 1700000000)
	binary.BigEndian.PutUint32(hdr[12:16], seq)
	binary.BigEndian.PutUint32(hdr[16:20], domain)
	return append(hdr, body...)
}

func TestV9TemplateAndData(t *testing.T) {
	d := NewDecoder()
	const exporter = "192.168.88.1:2055"
	fields := []tf{{1, 4, false}, {8, 4, false}, {12, 4, false}, {7, 2, false}, {11, 2, false}, {4, 1, false}, {2, 4, false}}
	if recs, err := d.Decode(v9Message(5, 1, 400, fields, nil, true), exporter); err != nil || len(recs) != 0 {
		t.Fatalf("template: recs=%d err=%v", len(recs), err)
	}
	// Record order follows the template, not the v4Record helper order.
	mk := func(src, dst string, sport, dport uint16, proto uint8, octets, packets uint32) []byte {
		var b []byte
		b = append(b, u32(octets)...)
		b = append(b, ip4Must(src)...)
		b = append(b, ip4Must(dst)...)
		b = append(b, u16(sport)...)
		b = append(b, u16(dport)...)
		b = append(b, proto)
		b = append(b, u32(packets)...)
		return b
	}
	msg := v9Message(5, 2, 400, nil, [][]byte{
		mk("198.51.100.9", "192.168.1.20", 443, 51000, 6, 4000, 4),
		mk("198.51.100.10", "192.168.1.20", 80, 51001, 6, 800, 2),
	}, false)
	recs, err := d.Decode(msg, exporter)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("got %d records, want 2", len(recs))
	}
	r := recs[0]
	if r.Octets != 4000 || r.Packets != 4 || r.SrcAddress.String() != "198.51.100.9" || r.DstPort != 51000 || r.SrcPort != 443 || r.Protocol != 6 || r.DomainID != 5 {
		t.Fatalf("unexpected record: %+v", r)
	}
}

func TestV5(t *testing.T) {
	pkt := make([]byte, 24+48)
	binary.BigEndian.PutUint16(pkt[0:2], 5)
	binary.BigEndian.PutUint16(pkt[2:4], 1)
	binary.BigEndian.PutUint16(pkt[22:24], 0)
	r := pkt[24:]
	copy(r[0:4], ip4Must("203.0.113.5"))
	copy(r[4:8], ip4Must("192.168.1.9"))
	binary.BigEndian.PutUint32(r[16:20], 3)
	binary.BigEndian.PutUint32(r[20:24], 1500)
	binary.BigEndian.PutUint16(r[32:34], 443)
	binary.BigEndian.PutUint16(r[34:36], 55555)
	r[37] = 0x18
	r[38] = 6
	recs, err := NewDecoder().Decode(pkt, "x")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].Octets != 1500 || recs[0].Packets != 3 || recs[0].DstAddress.String() != "192.168.1.9" || recs[0].Protocol != 6 || recs[0].SrcPort != 443 {
		t.Fatalf("unexpected v5 records: %+v", recs)
	}
}

func TestMalformedPacketsReturnErrors(t *testing.T) {
	d := NewDecoder()
	cases := [][]byte{
		nil,
		{0},
		{0, 1, 2, 3},
		u16(10),                              // short IPFIX
		append(u16(10), make([]byte, 14)...), // message length 0
		u16(9),                               // short v9
		u16(5),                               // short v5
	}
	for i, c := range cases {
		if _, err := d.Decode(c, "x"); err == nil {
			t.Errorf("case %d: expected error for %x", i, c)
		}
	}
	// IPFIX message whose total length is larger than the datagram.
	bad := ipfixMessage(1, 1, 256, v4Fields(), nil, true)
	binary.BigEndian.PutUint16(bad[2:4], uint16(len(bad)+10))
	if _, err := d.Decode(bad, "x"); err == nil {
		t.Error("expected truncated-message error")
	}
	// IPFIX set with a length that overruns the message.
	bad = ipfixMessage(1, 1, 256, v4Fields(), nil, true)
	binary.BigEndian.PutUint16(bad[18:20], 65000)
	if _, err := d.Decode(bad, "x"); err == nil {
		t.Error("expected bad-set-length error")
	}
	// Random-ish garbage must not panic.
	for v := 0; v < 300; v++ {
		p := make([]byte, v)
		for i := range p {
			p[i] = byte(i*37 + v)
		}
		if len(p) >= 2 {
			binary.BigEndian.PutUint16(p[0:2], 10)
		}
		_, _ = d.Decode(p, "x")
	}
}

func TestFlowEndReasonV9ReducedLengths(t *testing.T) {
	d := NewDecoder()
	// RouterOS may use reduced-size encoding for counters (1..8 bytes).
	fields := []tf{{8, 4, false}, {12, 4, false}, {1, 2, false}, {136, 1, false}}
	if _, err := d.Decode(v9Message(1, 1, 500, fields, nil, true), "e"); err != nil {
		t.Fatal(err)
	}
	var rec []byte
	rec = append(rec, ip4Must("198.51.100.20")...)
	rec = append(rec, ip4Must("192.168.1.3")...)
	rec = append(rec, 0x12, 0x34)
	rec = append(rec, 3)
	recs, err := d.Decode(v9Message(1, 2, 500, nil, [][]byte{rec}, false), "e")
	if err != nil || len(recs) != 1 {
		t.Fatalf("recs=%d err=%v", len(recs), err)
	}
	if recs[0].Octets != 0x1234 || !recs[0].HasFlowEndReason || recs[0].FlowEndReason != 3 {
		t.Fatalf("unexpected: %+v", recs[0])
	}
}

func TestIPFIXRouterOSSysUptimeTimestamps(t *testing.T) {
	d := NewDecoder()
	const exporter = "198.51.100.10:2055"
	fields := []tf{
		{60, 1, false}, {22, 4, false}, {21, 4, false}, {160, 8, false},
		{2, 8, false}, {1, 8, false}, {7, 2, false}, {11, 2, false}, {4, 1, false},
		{8, 4, false}, {12, 4, false}, {999, 4, true}, {224, 8, false},
	}
	if _, err := d.Decode(ipfixMessage(0, 1, 258, fields, nil, true), exporter); err != nil {
		t.Fatal(err)
	}
	const exportSec = uint32(1700000000)
	const refMs = uint64(exportSec) * 1000
	rawStart := uint32(3000000000)
	rawEnd := rawStart + 100
	// Place system init far enough back that the 32-bit uptime has wrapped once.
	sysInit := refMs - (uint64(1)<<32 + uint64(rawStart) + 5000)
	rec := []byte{0}
	rec = append(rec, u32(rawStart)...) // field 22 = flowStartSysUpTime
	rec = append(rec, u32(rawEnd)...)   // field 21 = flowEndSysUpTime
	rec = append(rec, u64(sysInit)...)
	rec = append(rec, u64(42)...)
	rec = append(rec, u64(233719)...)
	rec = append(rec, u16(443)...)
	rec = append(rec, u16(51828)...)
	rec = append(rec, 6)
	rec = append(rec, ip4Must("203.0.113.9")...)
	rec = append(rec, ip4Must("192.168.88.50")...)
	rec = append(rec, u32(0xdeadbeef)...) // enterprise field skipped
	rec = append(rec, u64(0)...)          // remaining RouterOS padding/counter field
	recs, err := d.Decode(ipfixMessage(0, 2, 258, nil, [][]byte{rec}, false), exporter)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 {
		t.Fatalf("got %d records", len(recs))
	}
	r := recs[0]
	if !r.HasStart || !r.HasEnd || r.StartMillis != refMs-5000 || r.EndMillis != refMs-4900 {
		t.Fatalf("bad RouterOS uptime conversion: start=%d end=%d has=%t/%t want %d/%d", r.StartMillis, r.EndMillis, r.HasStart, r.HasEnd, refMs-5000, refMs-4900)
	}
	if r.SrcAddress.String() != "203.0.113.9" || r.Octets != 233719 || r.Packets != 42 || r.SrcPort != 443 || r.DstPort != 51828 {
		t.Fatalf("bad fields: %+v", r)
	}
}
