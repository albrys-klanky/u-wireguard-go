/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const maxCPSTagBytes = 1000

type cpsSegmentKind uint8

const (
	cpsSegmentStatic cpsSegmentKind = iota
	cpsSegmentTimestamp
	cpsSegmentRandBytes
	cpsSegmentRandChars
	cpsSegmentRandDigits
)

type cpsSegment struct {
	kind   cpsSegmentKind
	data   []byte
	length int
}

type cpsChain struct {
	raw      string
	totalLen int
	segments []cpsSegment
}

var (
	cpsAlphaCharset = []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
	cpsDigitCharset = []byte("0123456789")
)

// parseCPSChain parses an AmneziaWG Custom Protocol Signature string (I1-I5).
// Supported tags:
//   - <b 0xHEX> : static bytes (non-empty even-length hex)
//   - <t>       : 32-bit big-endian Unix timestamp
//   - <r N>     : N random bytes (1 <= N <= 1000)
//   - <rc N>    : N random ASCII letters [A-Za-z] (1 <= N <= 1000)
//   - <rd N>    : N random ASCII digits [0-9] (1 <= N <= 1000)
//
// An empty string returns (nil, nil), disabling the corresponding I-packet.
func parseCPSChain(raw string) (*cpsChain, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}

	chain := &cpsChain{raw: trimmed}
	i := 0
	for i < len(trimmed) {
		if trimmed[i] != '<' {
			return nil, fmt.Errorf("unexpected character %q outside CPS tag at offset %d", trimmed[i], i)
		}
		end := strings.IndexByte(trimmed[i+1:], '>')
		if end < 0 {
			return nil, fmt.Errorf("unterminated CPS tag starting at offset %d", i)
		}
		inner := trimmed[i+1 : i+1+end]
		if strings.ContainsRune(inner, '<') {
			return nil, fmt.Errorf("nested '<' in CPS tag <%s>", inner)
		}
		if inner == "" {
			return nil, errors.New("empty CPS tag <>")
		}

		seg, segLen, err := parseCPSTag(inner)
		if err != nil {
			return nil, err
		}
		chain.segments = append(chain.segments, seg)
		chain.totalLen += segLen
		if chain.totalLen > MaxMessageSize-MessageEncapsulatingTransportSize {
			return nil, fmt.Errorf("CPS packet length %d exceeds maximum %d", chain.totalLen, MaxMessageSize-MessageEncapsulatingTransportSize)
		}
		i += end + 2
	}
	if len(chain.segments) == 0 {
		return nil, errors.New("CPS chain contains no tags")
	}
	return chain, nil
}

func parseCPSTag(inner string) (cpsSegment, int, error) {
	tag, arg, hasArg := strings.Cut(inner, " ")
	arg = strings.TrimSpace(arg)
	switch tag {
	case "b":
		if !hasArg || arg == "" {
			return cpsSegment{}, 0, errors.New("CPS <b> tag requires 0x-prefixed hex argument")
		}
		var hexBody string
		if strings.HasPrefix(arg, "0x") || strings.HasPrefix(arg, "0X") {
			hexBody = arg[2:]
		} else {
			return cpsSegment{}, 0, fmt.Errorf("CPS <b> tag must start with 0x, got %q", arg)
		}
		if len(hexBody) == 0 || len(hexBody)%2 != 0 {
			return cpsSegment{}, 0, fmt.Errorf("CPS <b> tag hex argument must have non-empty even length, got %q", arg)
		}
		decoded, err := hex.DecodeString(hexBody)
		if err != nil {
			return cpsSegment{}, 0, fmt.Errorf("CPS <b> invalid hex %q: %w", arg, err)
		}
		return cpsSegment{kind: cpsSegmentStatic, data: decoded, length: len(decoded)}, len(decoded), nil

	case "t":
		if hasArg && arg != "" {
			return cpsSegment{}, 0, fmt.Errorf("CPS <t> tag takes no argument, got %q", arg)
		}
		return cpsSegment{kind: cpsSegmentTimestamp, length: 4}, 4, nil

	case "r", "rc", "rd":
		if !hasArg || arg == "" {
			return cpsSegment{}, 0, fmt.Errorf("CPS <%s> tag requires length argument", tag)
		}
		n, err := strconv.Atoi(arg)
		if err != nil || n < 1 || n > maxCPSTagBytes {
			return cpsSegment{}, 0, fmt.Errorf("CPS <%s> length must be in 1..%d, got %q", tag, maxCPSTagBytes, arg)
		}
		kind := cpsSegmentRandBytes
		if tag == "rc" {
			kind = cpsSegmentRandChars
		} else if tag == "rd" {
			kind = cpsSegmentRandDigits
		}
		return cpsSegment{kind: kind, length: n}, n, nil

	default:
		return cpsSegment{}, 0, fmt.Errorf("unknown CPS tag <%s>", tag)
	}
}

// Generate allocates a packet buffer with leading MessageEncapsulatingTransportSize headroom
// and writes the obfuscated CPS payload starting at offset MessageEncapsulatingTransportSize.
func (c *cpsChain) Generate() ([]byte, error) {
	buf := make([]byte, MessageEncapsulatingTransportSize+c.totalLen)
	dst := buf[MessageEncapsulatingTransportSize:]
	off := 0
	for _, seg := range c.segments {
		switch seg.kind {
		case cpsSegmentStatic:
			off += copy(dst[off:], seg.data)
		case cpsSegmentTimestamp:
			binary.BigEndian.PutUint32(dst[off:off+4], uint32(time.Now().Unix()))
			off += 4
		case cpsSegmentRandBytes:
			if _, err := rand.Read(dst[off : off+seg.length]); err != nil {
				return nil, err
			}
			off += seg.length
		case cpsSegmentRandChars:
			if err := fillRandomFromCharset(dst[off:off+seg.length], cpsAlphaCharset); err != nil {
				return nil, err
			}
			off += seg.length
		case cpsSegmentRandDigits:
			if err := fillRandomFromCharset(dst[off:off+seg.length], cpsDigitCharset); err != nil {
				return nil, err
			}
			off += seg.length
		}
	}
	return buf, nil
}

func fillRandomFromCharset(dst, charset []byte) error {
	if len(dst) == 0 {
		return nil
	}
	if _, err := rand.Read(dst); err != nil {
		return err
	}
	// Map random bytes cleanly onto charset. Slight modulo bias on 256%len is acceptable
	// for protocol mimicry junk, or use rejection sampling for uniform distribution.
	limit := 256 - (256 % len(charset))
	var scratch [64]byte
	for i := range dst {
		b := int(dst[i])
		for b >= limit {
			if _, err := rand.Read(scratch[:1]); err != nil {
				return err
			}
			b = int(scratch[0])
		}
		dst[i] = charset[b%len(charset)]
	}
	return nil
}
