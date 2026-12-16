package netflow

import (
	"encoding/binary"
	"testing"
)

func TestIPFIXMessageMetadataTimestampsAndDataRecordCount(t *testing.T) {
	d := NewDecoder()
	const exporter = "192.168.88.1"
	fields := append(v4Fields(), tf{152, 8, false}, tf{153, 8, false})
	tmpl := ipfixMessage(9, 100, 300, fields, nil, true)
	msg, err := d.DecodeMessage(tmpl, exporter)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Version != VersionIPFIX || msg.Sequence != 100 || msg.DomainID != 9 || msg.DataRecords != 0 {
		t.Fatalf("template metadata wrong: %+v", msg)
	}
	mk := func(src, dst string, start, end uint64) []byte {
		var r []byte
		r = append(r, v4Record(src, dst, 443, 50000, 6, 1234, 2)...)
		r = append(r, u64(start)...)
		r = append(r, u64(end)...)
		return r
	}
	start, end := uint64(1700000000123), uint64(1700000010123)
	data := ipfixMessage(9, 105, 300, nil, [][]byte{
		mk("203.0.113.10", "192.168.1.50", start, end),
		mk("0.0.0.0", "0.0.0.0", start, end), // counted as data record but not returned
	}, false)
	msg, err = d.DecodeMessage(data, exporter)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Sequence != 105 || msg.ExportTime != 1700000000 || msg.DomainID != 9 {
		t.Fatalf("metadata wrong: %+v", msg)
	}
	if msg.DataRecords != 2 || len(msg.Records) != 1 {
		t.Fatalf("DataRecords=%d records=%d, want 2 and 1", msg.DataRecords, len(msg.Records))
	}
	r := msg.Records[0]
	if !r.HasStart || !r.HasEnd || r.StartMillis != start || r.EndMillis != end {
		t.Fatalf("timestamps missing/wrong: %+v", r)
	}
}

func TestIPFIXSecondTimestamps(t *testing.T) {
	d := NewDecoder()
	fields := append(v4Fields(), tf{150, 4, false}, tf{151, 4, false})
	if _, err := d.Decode(ipfixMessage(1, 1, 256, fields, nil, true), "e"); err != nil {
		t.Fatal(err)
	}
	var rec []byte
	rec = append(rec, v4Record("203.0.113.10", "192.168.1.50", 443, 50000, 6, 10, 1)...)
	var sec [4]byte
	binary.BigEndian.PutUint32(sec[:], 1700000000)
	rec = append(rec, sec[:]...)
	binary.BigEndian.PutUint32(sec[:], 1700000015)
	rec = append(rec, sec[:]...)
	msg, err := d.DecodeMessage(ipfixMessage(1, 2, 256, nil, [][]byte{rec}, false), "e")
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Records) != 1 || !msg.Records[0].HasStart || msg.Records[0].StartMillis != 1700000000000 || msg.Records[0].EndMillis != 1700000015000 {
		t.Fatalf("seconds fields wrong: %+v", msg.Records)
	}
}
