package netflow

import (
	"encoding/binary"
	"testing"
)

func TestIPFIXInterfaceAndTCPControlBits(t *testing.T) {
	d := NewDecoder()
	fields := []tf{{8, 4, false}, {12, 4, false}, {7, 2, false}, {11, 2, false}, {4, 1, false}, {6, 1, false}, {10, 4, false}, {14, 4, false}, {1, 4, false}, {2, 4, false}}
	if _, err := d.Decode(ipfixMessage(0, 1, 300, fields, nil, true), "e"); err != nil {
		t.Fatal(err)
	}
	rec := append([]byte{}, ip4Must("58.247.187.157")...)
	rec = append(rec, ip4Must("10.179.162.46")...)
	rec = append(rec, u16(12119)...)
	rec = append(rec, u16(65040)...)
	rec = append(rec, 6, 0x12)
	rec = append(rec, u32(16)...) // ingressInterface = pppoe-out1 ifIndex
	rec = append(rec, u32(10)...) // egressInterface = LAN
	rec = append(rec, u32(144)...)
	rec = append(rec, u32(3)...)
	got, err := d.Decode(ipfixMessage(0, 2, 300, nil, [][]byte{rec}, false), "e")
	if err != nil || len(got) != 1 {
		t.Fatalf("decode: len=%d err=%v", len(got), err)
	}
	r := got[0]
	if r.IngressInterface != 16 || r.EgressInterface != 10 || r.TCPControlBits != 0x12 {
		t.Fatalf("missing passive metadata: %+v", r)
	}
	_ = binary.BigEndian
}
