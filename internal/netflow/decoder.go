// Package netflow decodes NetFlow v5/v9 and IPFIX packets as exported by
// MikroTik RouterOS Traffic Flow. Only IPv4 records are returned.
package netflow

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	Version5     = 5
	Version9     = 9
	VersionIPFIX = 10
)

// Record is the subset of a flow record rosflowd uses. Octets and Packets are
// the deltas carried by this record (IPFIX octetDeltaCount/packetDeltaCount).
type Record struct {
	DomainID   uint32
	SrcAddress netip.Addr
	DstAddress netip.Addr
	SrcPort    uint16
	DstPort    uint16
	Protocol   uint8
	Octets     uint64
	Packets    uint64
	// RouterOS exports interface indices and TCP flags in its Traffic Flow
	// template. These are used only for passive F-slot occupancy accounting.
	IngressInterface uint32
	EgressInterface  uint32
	TCPControlBits   uint8
	FlowEndReason    uint8
	HasFlowEndReason bool
	StartMillis      uint64 // flowStartMilliseconds (or flowStartSeconds*1000)
	EndMillis        uint64 // flowEndMilliseconds (or flowEndSeconds*1000)
	HasStart         bool
	HasEnd           bool
	// RouterOS IPFIX exports flowStartSysUpTime/flowEndSysUpTime plus
	// systemInitTimeMilliseconds instead of absolute millisecond timestamps.
	SysInitMillis     uint64
	StartUptimeMillis uint32
	EndUptimeMillis   uint32
	HasStartUptime    bool
	HasEndUptime      bool
}

// Message is one decoded UDP datagram plus the header fields needed by the
// collector for duplicate and sequence-gap detection.
type Message struct {
	Version     int
	Sequence    uint32
	ExportTime  uint32
	DomainID    uint32
	DataRecords int // data records parsed, including records without IPv4 endpoints
	Records     []Record
}

// Field is one template field descriptor.
type Field struct {
	ID         uint16
	Length     uint16
	Enterprise bool
}

type templateKey struct {
	exporter string
	domain   uint32
}

// Decoder keeps the NetFlow v9 / IPFIX templates received from each exporter.
// It is not safe for concurrent use; the UDP reader goroutine owns it.
type Decoder struct {
	templates map[templateKey]map[uint16][]Field
}

func NewDecoder() *Decoder {
	return &Decoder{templates: make(map[templateKey]map[uint16][]Field)}
}

// Decode decodes one UDP datagram. exporter identifies the sender (remote
// address) and separates template namespaces. Unknown data templates are
// ignored, since a collector may start between template refreshes.
func (d *Decoder) Decode(packet []byte, exporter string) ([]Record, error) {
	m, err := d.DecodeMessage(packet, exporter)
	return m.Records, err
}

// DecodeMessage decodes one UDP datagram and reports header metadata.
func (d *Decoder) DecodeMessage(packet []byte, exporter string) (Message, error) {
	if len(packet) < 2 {
		return Message{}, errors.New("netflow: short packet")
	}
	switch binary.BigEndian.Uint16(packet[:2]) {
	case VersionIPFIX:
		return d.decodeIPFIX(packet, exporter)
	case Version9:
		return d.decodeV9(packet, exporter)
	case Version5:
		return decodeV5(packet)
	default:
		return Message{}, fmt.Errorf("netflow: unsupported version %d (enable IPFIX or NetFlow v9 on RouterOS; v5 is also accepted)", binary.BigEndian.Uint16(packet[:2]))
	}
}

func (d *Decoder) lookup(exporter string, domain uint32, id uint16) ([]Field, bool) {
	m := d.templates[templateKey{exporter: exporter, domain: domain}]
	if m == nil {
		return nil, false
	}
	f := m[id]
	return f, len(f) > 0
}

func (d *Decoder) store(exporter string, domain uint32, id uint16, fields []Field) {
	key := templateKey{exporter: exporter, domain: domain}
	if len(fields) == 0 {
		if m := d.templates[key]; m != nil {
			delete(m, id)
		}
		return
	}
	m := d.templates[key]
	if m == nil {
		m = make(map[uint16][]Field)
		d.templates[key] = m
	}
	m[id] = fields
}

func (d *Decoder) decodeIPFIX(pkt []byte, exporter string) (Message, error) {
	var msg Message
	msg.Version = VersionIPFIX
	if len(pkt) < 16 {
		return msg, errors.New("ipfix: short header")
	}
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if msgLen < 16 {
		return msg, fmt.Errorf("ipfix: invalid message length %d", msgLen)
	}
	if msgLen > len(pkt) {
		return msg, fmt.Errorf("ipfix: truncated message: header says %d bytes, got %d", msgLen, len(pkt))
	}
	pkt = pkt[:msgLen]
	domain := binary.BigEndian.Uint32(pkt[12:16])
	msg.Sequence = binary.BigEndian.Uint32(pkt[8:12])
	msg.ExportTime = binary.BigEndian.Uint32(pkt[4:8])
	msg.DomainID = domain
	for off := 16; off+4 <= len(pkt); {
		setID := binary.BigEndian.Uint16(pkt[off : off+2])
		setLen := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		if setLen < 4 || off+setLen > len(pkt) {
			return msg, fmt.Errorf("ipfix: bad set %d length %d at offset %d", setID, setLen, off)
		}
		set := pkt[off+4 : off+setLen]
		off += setLen
		switch {
		case setID == 2:
			if err := d.parseIPFIXTemplates(set, exporter, domain); err != nil {
				return msg, err
			}
		case setID == 3:
			// Options templates (sampling, etc.) are intentionally not used.
			// Their data sets will be skipped as unknown templates.
		case setID >= 256:
			fields, ok := d.lookup(exporter, domain, setID)
			if !ok {
				continue
			}
			recs, total, err := decodeDataSet(set, fields, true)
			for i := range recs {
				recs[i].DomainID = domain
			}
			applySysUptimeTimestamps(recs, msg.ExportTime)
			msg.DataRecords += total
			msg.Records = append(msg.Records, recs...)
			if err != nil {
				return msg, err
			}
		}
	}
	return msg, nil
}

func (d *Decoder) parseIPFIXTemplates(set []byte, exporter string, domain uint32) error {
	for off := 0; off < len(set); {
		if len(set)-off < 4 {
			if !allZero(set[off:]) {
				return errors.New("ipfix: malformed template set padding")
			}
			break
		}
		tid := binary.BigEndian.Uint16(set[off : off+2])
		count := int(binary.BigEndian.Uint16(set[off+2 : off+4]))
		if tid == 0 {
			break
		}
		if tid < 256 {
			return fmt.Errorf("ipfix: invalid template id %d", tid)
		}
		off += 4
		if count == 0 {
			d.store(exporter, domain, tid, nil) // withdrawal
			continue
		}
		if count > 2048 {
			return fmt.Errorf("ipfix: template %d has too many fields: %d", tid, count)
		}
		fields := make([]Field, 0, count)
		for i := 0; i < count; i++ {
			if off+4 > len(set) {
				return fmt.Errorf("ipfix: truncated template %d", tid)
			}
			raw := binary.BigEndian.Uint16(set[off : off+2])
			length := binary.BigEndian.Uint16(set[off+2 : off+4])
			off += 4
			enterprise := raw&0x8000 != 0
			if enterprise {
				if off+4 > len(set) {
					return fmt.Errorf("ipfix: truncated enterprise field in template %d", tid)
				}
				off += 4
			}
			if length == 0 {
				return fmt.Errorf("ipfix: zero-length field in template %d", tid)
			}
			fields = append(fields, Field{ID: raw & 0x7fff, Length: length, Enterprise: enterprise})
		}
		d.store(exporter, domain, tid, fields)
	}
	return nil
}

func (d *Decoder) decodeV9(pkt []byte, exporter string) (Message, error) {
	var msg Message
	msg.Version = Version9
	if len(pkt) < 20 {
		return msg, errors.New("netflow v9: short header")
	}
	domain := binary.BigEndian.Uint32(pkt[16:20])
	msg.ExportTime = binary.BigEndian.Uint32(pkt[8:12])
	msg.Sequence = binary.BigEndian.Uint32(pkt[12:16])
	msg.DomainID = domain
	for off := 20; off+4 <= len(pkt); {
		setID := binary.BigEndian.Uint16(pkt[off : off+2])
		setLen := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		if setLen < 4 || off+setLen > len(pkt) {
			return msg, fmt.Errorf("netflow v9: bad flowset %d length %d at offset %d", setID, setLen, off)
		}
		set := pkt[off+4 : off+setLen]
		off += setLen
		switch {
		case setID == 0:
			if err := d.parseV9Templates(set, exporter, domain); err != nil {
				return msg, err
			}
		case setID == 1:
			// Options templates are intentionally ignored.
		case setID >= 256:
			fields, ok := d.lookup(exporter, domain, setID)
			if !ok {
				continue
			}
			recs, total, err := decodeDataSet(set, fields, false)
			for i := range recs {
				recs[i].DomainID = domain
			}
			msg.DataRecords += total
			msg.Records = append(msg.Records, recs...)
			if err != nil {
				return msg, err
			}
		}
	}
	return msg, nil
}

func (d *Decoder) parseV9Templates(set []byte, exporter string, domain uint32) error {
	for off := 0; off+4 <= len(set); {
		tid := binary.BigEndian.Uint16(set[off : off+2])
		count := int(binary.BigEndian.Uint16(set[off+2 : off+4]))
		off += 4
		if tid == 0 {
			break
		}
		if tid < 256 {
			return fmt.Errorf("netflow v9: invalid template id %d", tid)
		}
		if count == 0 {
			d.store(exporter, domain, tid, nil)
			continue
		}
		if count > 2048 {
			return fmt.Errorf("netflow v9: template %d has too many fields: %d", tid, count)
		}
		if off+count*4 > len(set) {
			return fmt.Errorf("netflow v9: truncated template %d", tid)
		}
		fields := make([]Field, 0, count)
		for i := 0; i < count; i++ {
			id := binary.BigEndian.Uint16(set[off : off+2])
			length := binary.BigEndian.Uint16(set[off+2 : off+4])
			off += 4
			if length == 0 {
				return fmt.Errorf("netflow v9: zero-length field in template %d", tid)
			}
			fields = append(fields, Field{ID: id, Length: length})
		}
		d.store(exporter, domain, tid, fields)
	}
	return nil
}

func decodeDataSet(set []byte, fields []Field, ipfix bool) ([]Record, int, error) {
	if len(fields) == 0 {
		return nil, 0, nil
	}
	fixedLen := 0
	variable := false
	for _, f := range fields {
		if ipfix && f.Length == 0xffff {
			variable = true
			break
		}
		fixedLen += int(f.Length)
	}
	var out []Record
	total := 0
	if !variable {
		if fixedLen <= 0 {
			return nil, 0, errors.New("netflow: empty template record length")
		}
		for off := 0; off+fixedLen <= len(set); {
			chunk := set[off : off+fixedLen]
			if allZero(chunk) {
				break // trailing set padding, not a Data Record
			}
			off += fixedLen
			rec, _, ok, err := extractRecord(chunk, fields, ipfix)
			if err != nil {
				return out, total, err
			}
			total++
			if ok {
				out = append(out, rec)
			}
		}
		return out, total, nil
	}
	for off := 0; off < len(set); {
		if allZero(set[off:]) {
			break
		}
		rec, used, ok, err := extractRecord(set[off:], fields, ipfix)
		if err != nil {
			return out, total, err
		}
		if used <= 0 {
			return out, total, errors.New("netflow: zero-byte variable record")
		}
		off += used
		total++
		if ok {
			out = append(out, rec)
		}
	}
	return out, total, nil
}

// extractRecord parses one record from data and returns the bytes consumed.
func extractRecord(data []byte, fields []Field, ipfix bool) (Record, int, bool, error) {
	var rec Record
	var src, dst netip.Addr
	var hasSrc, hasDst bool
	off := 0
	for _, f := range fields {
		length := int(f.Length)
		if ipfix && f.Length == 0xffff {
			if off >= len(data) {
				return rec, off, false, errors.New("ipfix: truncated variable-length field")
			}
			n := int(data[off])
			off++
			if n == 255 {
				if off+2 > len(data) {
					return rec, off, false, errors.New("ipfix: truncated variable-length field length")
				}
				n = int(binary.BigEndian.Uint16(data[off : off+2]))
				off += 2
			}
			length = n
		}
		if length < 0 || off+length > len(data) {
			return rec, off, false, errors.New("netflow: truncated data record")
		}
		v := data[off : off+length]
		off += length
		if f.Enterprise {
			continue
		}
		switch f.ID {
		case 1: // octetDeltaCount
			x, ok := uintBE(v)
			if !ok {
				return rec, off, false, errors.New("netflow: invalid octetDeltaCount length")
			}
			rec.Octets = x
		case 2: // packetDeltaCount
			x, ok := uintBE(v)
			if !ok {
				return rec, off, false, errors.New("netflow: invalid packetDeltaCount length")
			}
			rec.Packets = x
		case 4: // protocolIdentifier
			if length == 1 {
				rec.Protocol = v[0]
			}
		case 6: // tcpControlBits
			if length == 1 {
				rec.TCPControlBits = v[0]
			}
		case 10: // ingressInterface
			if length == 4 {
				rec.IngressInterface = binary.BigEndian.Uint32(v)
			}
		case 14: // egressInterface
			if length == 4 {
				rec.EgressInterface = binary.BigEndian.Uint32(v)
			}
		case 7: // sourceTransportPort
			if length == 2 {
				rec.SrcPort = binary.BigEndian.Uint16(v)
			}
		case 8: // sourceIPv4Address
			if length == 4 {
				src = netip.AddrFrom4([4]byte(v))
				hasSrc = true
			}
		case 11: // destinationTransportPort
			if length == 2 {
				rec.DstPort = binary.BigEndian.Uint16(v)
			}
		case 12: // destinationIPv4Address
			if length == 4 {
				dst = netip.AddrFrom4([4]byte(v))
				hasDst = true
			}
		case 136: // flowEndReason
			if length == 1 {
				rec.FlowEndReason = v[0]
				rec.HasFlowEndReason = true
			}
		case 21: // flowEndSysUpTime (milliseconds since system init)
			if length == 4 {
				rec.EndUptimeMillis = binary.BigEndian.Uint32(v)
				rec.HasEndUptime = true
			}
		case 22: // flowStartSysUpTime (milliseconds since system init)
			if length == 4 {
				rec.StartUptimeMillis = binary.BigEndian.Uint32(v)
				rec.HasStartUptime = true
			}
		case 160: // systemInitTimeMilliseconds
			if length == 8 {
				rec.SysInitMillis = binary.BigEndian.Uint64(v)
			}
		case 150: // flowStartSeconds
			if length == 4 {
				rec.StartMillis = uint64(binary.BigEndian.Uint32(v)) * 1000
				rec.HasStart = true
			}
		case 151: // flowEndSeconds
			if length == 4 {
				rec.EndMillis = uint64(binary.BigEndian.Uint32(v)) * 1000
				rec.HasEnd = true
			}
		case 152: // flowStartMilliseconds
			if length == 8 {
				rec.StartMillis = binary.BigEndian.Uint64(v)
				rec.HasStart = true
			}
		case 153: // flowEndMilliseconds
			if length == 8 {
				rec.EndMillis = binary.BigEndian.Uint64(v)
				rec.HasEnd = true
			}
		}
	}
	if !hasSrc || !hasDst || src.IsUnspecified() || dst.IsUnspecified() {
		return rec, off, false, nil
	}
	rec.SrcAddress = src
	rec.DstAddress = dst
	return rec, off, true, nil
}

// applySysUptimeTimestamps converts RouterOS' uptime-based flow timestamps
// (fields 21/22 + 160) into absolute Unix milliseconds. The uptime counters
// are 32-bit milliseconds and wrap every 2^32 ms, so the wrap count is chosen
// from the message ExportTime. Direct flowStart/End fields take precedence.
func applySysUptimeTimestamps(recs []Record, exportTime uint32) {
	for i := range recs {
		r := &recs[i]
		if r.SysInitMillis == 0 {
			continue
		}
		if !r.HasStart && r.HasStartUptime {
			if ms := uptimeToUnixMillis(r.SysInitMillis, r.StartUptimeMillis, exportTime); ms != 0 {
				r.StartMillis = ms
				r.HasStart = true
			}
		}
		if !r.HasEnd && r.HasEndUptime {
			if ms := uptimeToUnixMillis(r.SysInitMillis, r.EndUptimeMillis, exportTime); ms != 0 {
				r.EndMillis = ms
				r.HasEnd = true
			}
		}
	}
}

func uptimeToUnixMillis(sysInitMillis uint64, uptimeMillis uint32, exportTime uint32) uint64 {
	const period = uint64(1) << 32
	raw := uint64(uptimeMillis)
	ref := uint64(exportTime) * 1000
	if ref <= sysInitMillis {
		return sysInitMillis + raw
	}
	elapsed := ref - sysInitMillis
	if elapsed < raw {
		// ExportTime has one-second resolution and may floor just below the
		// reported uptime; do not wrap in that case.
		return sysInitMillis + raw
	}
	wraps := (elapsed - raw) / period
	return sysInitMillis + raw + wraps*period
}

func decodeV5(pkt []byte) (Message, error) {
	var msg Message
	msg.Version = Version5
	if len(pkt) < 24 {
		return msg, errors.New("netflow v5: short header")
	}
	count := int(binary.BigEndian.Uint16(pkt[2:4]))
	const recLen = 48
	if len(pkt) < 24+count*recLen {
		return msg, fmt.Errorf("netflow v5: truncated: %d records declared", count)
	}
	msg.ExportTime = binary.BigEndian.Uint32(pkt[8:12])
	msg.Sequence = binary.BigEndian.Uint32(pkt[16:20])
	out := make([]Record, 0, count)
	for i := 0; i < count; i++ {
		r := pkt[24+i*recLen : 24+(i+1)*recLen]
		src := netip.AddrFrom4([4]byte(r[0:4]))
		dst := netip.AddrFrom4([4]byte(r[4:8]))
		if src.IsUnspecified() || dst.IsUnspecified() {
			continue
		}
		out = append(out, Record{
			SrcAddress: src,
			DstAddress: dst,
			Packets:    uint64(binary.BigEndian.Uint32(r[16:20])),
			Octets:     uint64(binary.BigEndian.Uint32(r[20:24])),
			SrcPort:    binary.BigEndian.Uint16(r[32:34]),
			DstPort:    binary.BigEndian.Uint16(r[34:36]),
			Protocol:   r[38],
		})
	}
	msg.DataRecords = count
	msg.Records = out
	return msg, nil
}

func uintBE(b []byte) (uint64, bool) {
	if len(b) < 1 || len(b) > 8 {
		return 0, false
	}
	var x uint64
	for _, c := range b {
		x = x<<8 | uint64(c)
	}
	return x, true
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
