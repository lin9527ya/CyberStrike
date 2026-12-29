// Package dohwire encodes CyberStrike carrier frames inside RFC 8484
// application/dns-message bodies. The DNS message stays a syntactically valid
// wire-format message (header + one TXT question + OPT additional records); the
// opaque carrier payload travels in a private EDNS0 option split across records.
package dohwire

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// MaxPayload bounds the carrier payload carried by one DNS message.
	MaxPayload = 2 << 20
	// maxChunk keeps each OPT RDATA well below the uint16 RDLENGTH limit.
	maxChunk     = 60000
	optCode      = 65001
	optRecordTTL = 0
)

var (
	errShort     = errors.New("dohwire: message too short")
	errMalformed = errors.New("dohwire: malformed message")
	errTooLarge  = errors.New("dohwire: payload too large")
)

var questionName = []byte{2, 'c', 's', 3, 'd', 'o', 'h', 0}

func appendUint16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

func appendUint32(b []byte, v uint32) []byte {
	return append(b, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func encode(id uint16, flags uint16, payload []byte) ([]byte, error) {
	if len(payload) > MaxPayload {
		return nil, errTooLarge
	}
	chunks := 0
	if len(payload) > 0 {
		chunks = (len(payload) + maxChunk - 1) / maxChunk
	} else {
		chunks = 1 // keep one OPT record so an empty payload round-trips
	}
	out := make([]byte, 0, 12+len(questionName)+4+chunks*(11+4)+len(payload))
	out = appendUint16(out, id)
	out = appendUint16(out, flags)
	out = appendUint16(out, 1) // QDCOUNT
	out = appendUint16(out, 0) // ANCOUNT
	out = appendUint16(out, 0) // NSCOUNT
	out = appendUint16(out, uint16(chunks))
	out = append(out, questionName...)
	out = appendUint16(out, 16) // QTYPE TXT
	out = appendUint16(out, 1)  // QCLASS IN
	remaining := payload
	for i := 0; i < chunks; i++ {
		n := len(remaining)
		if n > maxChunk {
			n = maxChunk
		}
		chunk := remaining[:n]
		remaining = remaining[n:]
		// OPT pseudo-RR: root name, TYPE=41, CLASS=4096, TTL=0.
		out = append(out, 0)
		out = appendUint16(out, 41)
		out = appendUint16(out, 4096)
		out = appendUint32(out, optRecordTTL)
		rdlen := 4 + len(chunk)
		out = appendUint16(out, uint16(rdlen))
		out = appendUint16(out, optCode)
		out = appendUint16(out, uint16(len(chunk)))
		out = append(out, chunk...)
	}
	return out, nil
}

func randomID() (uint16, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b[:]), nil
}

// EncodeQuery wraps a carrier payload in a DNS query message.
func EncodeQuery(payload []byte) ([]byte, error) {
	id, err := randomID()
	if err != nil {
		return nil, err
	}
	return encode(id, 0x0100, payload)
}

// EncodeResponse wraps a carrier payload in a DNS response echoing id.
func EncodeResponse(id uint16, payload []byte) ([]byte, error) {
	return encode(id, 0x8180, payload)
}

func skipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errMalformed
		}
		l := int(msg[off])
		off++
		if l == 0 {
			return off, nil
		}
		if l&0xC0 != 0 {
			// Compression pointers are not produced by the encoder; reject
			// them so a crafted message cannot point outside the buffer.
			return 0, errMalformed
		}
		if off+l > len(msg) {
			return 0, errMalformed
		}
		off += l
	}
}

func decode(msg []byte) (uint16, []byte, error) {
	if len(msg) < 12 {
		return 0, nil, errShort
	}
	id := binary.BigEndian.Uint16(msg[0:2])
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	ar := int(binary.BigEndian.Uint16(msg[10:12]))
	if qd != 1 {
		return 0, nil, fmt.Errorf("%w: qdcount %d", errMalformed, qd)
	}
	off := 12
	for i := 0; i < qd; i++ {
		next, err := skipName(msg, off)
		if err != nil {
			return 0, nil, err
		}
		off = next
		if off+4 > len(msg) {
			return 0, nil, errMalformed
		}
		off += 4 // QTYPE + QCLASS
	}
	var payload []byte
	for i := 0; i < ar; i++ {
		next, err := skipName(msg, off)
		if err != nil {
			return 0, nil, err
		}
		off = next
		if off+10 > len(msg) {
			return 0, nil, errMalformed
		}
		rrType := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if rdlen < 0 || off+rdlen > len(msg) {
			return 0, nil, errMalformed
		}
		rdata := msg[off : off+rdlen]
		off += rdlen
		if rrType != 41 {
			continue
		}
		pos := 0
		for pos < len(rdata) {
			if pos+4 > len(rdata) {
				return 0, nil, errMalformed
			}
			code := binary.BigEndian.Uint16(rdata[pos : pos+2])
			olen := int(binary.BigEndian.Uint16(rdata[pos+2 : pos+4]))
			pos += 4
			if pos+olen > len(rdata) {
				return 0, nil, errMalformed
			}
			if code == optCode {
				if len(payload)+olen > MaxPayload {
					return 0, nil, errTooLarge
				}
				payload = append(payload, rdata[pos:pos+olen]...)
			}
			pos += olen
		}
	}
	if payload == nil {
		payload = []byte{}
	}
	return id, payload, nil
}

// DecodeQuery extracts the carrier payload and DNS message ID from a query.
func DecodeQuery(msg []byte) (uint16, []byte, error) {
	return decode(msg)
}

// DecodeResponse extracts the carrier payload from a DNS response.
func DecodeResponse(msg []byte) ([]byte, error) {
	_, payload, err := decode(msg)
	return payload, err
}
