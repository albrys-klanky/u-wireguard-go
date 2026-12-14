/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 u-sing-box contributors. All Rights Reserved.
 */

package device

import (
	"context"
	"encoding/hex"
	"math"
	"strings"
	"testing"

	"github.com/albrys-klanky/u-wireguard-go/conn"
)

func FuzzAWGParseCPS(f *testing.F) {
	seeds := []string{
		"",
		"   ",
		"<b 0xdeadbeef>",
		"<b 0x00112233><c><t><r 16><rc 12><rd 8>",
		"<r 1000>",
		"<r 1001>",
		"<b 0x123>",
		"stray<t>",
		"<unclosed",
		"<>",
		"<b <t>>",
		"<r 0>",
		"<rc -1>",
		"<r 1>\nprivate_key=00",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		chain, err := parseCPSChain(raw)
		if err != nil || chain == nil {
			return
		}
		if _, err := chain.Generate(); err != nil {
			t.Fatalf("valid parsed chain failed Generate: %v", err)
		}
	})
}

func FuzzAWGParseUintRange(f *testing.F) {
	seeds := []string{
		"",
		"(off)",
		"0",
		"1",
		"15",
		"100-200",
		"200-100",
		"0-65535",
		"1-4294967295",
		"-10",
		"10-",
		"18446744073709551616",
		"not-a-number",
		"10-20-30",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if r16, err := ParseUintRange(raw, math.MaxUint16); err == nil {
			if r16.Min > r16.Max || uint64(r16.Max) > math.MaxUint16 {
				t.Fatalf("invalid uint16 range invariant violated: %+v", r16)
			}
		}
		if r32, err := ParseUintRange(raw, math.MaxUint32); err == nil {
			if r32.Min > r32.Max {
				t.Fatalf("invalid uint32 range invariant violated: %+v", r32)
			}
		}
	})
}

func FuzzAWGReceiveAndDemux(f *testing.F) {
	f.Add([]byte{1, 0, 0, 0}, uint8(0))
	f.Add(make([]byte, 16+MessageInitiationSize), uint8(1))
	f.Add(make([]byte, 24+MessageTransportSize+32), uint8(2))
	f.Add([]byte("arbitrary\njunk\r\n=lines"), uint8(3))

	hpkHex := hex.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	tunDev := &unitCapturingTUN{inbound: make(chan []byte, 4), packetsOut: make(chan []byte, 4), done: make(chan struct{}), mtu: 1408, name: "fuzz"}
	dev := NewDevice(context.Background(), tunDev, conn.NewStdNetBind(nil), NewLogger(LogLevelSilent, ""), 1)
	defer dev.Close()
	_ = dev.IpcSet(strings.Join([]string{
		"s1=16", "s2=20", "s3=24", "s4=28",
		"h1=1000-2000", "h2=2001-3000", "h3=3001-4000", "h4=4001-5000",
		"header_protection_key=" + hpkHex,
		"random_trailers=true",
	}, "\n"))

	f.Fuzz(func(t *testing.T, data []byte, mode uint8) {
		switch mode % 3 {
		case 0:
			canon, _, pad, _, ok := dev.DeterminePacketTypeAndPadding(data)
			if ok && int(pad) > len(data) {
				t.Fatalf("invalid padding %d > packet len %d (type=%d)", pad, len(data), canon)
			}
		case 1:
			// Also ensure DeterminePacketTypeAndPadding tolerates short/empty slices without HPK.
			plain := &Device{}
			plain.headers.init.Store(UintRange{Min: 1, Max: 1})
			plain.headers.response.Store(UintRange{Min: 2, Max: 2})
			plain.headers.cookie.Store(UintRange{Min: 3, Max: 3})
			plain.headers.transport.Store(UintRange{Min: 4, Max: 4})
			_, _, _, _, _ = plain.DeterminePacketTypeAndPadding(data)
		case 2:
			_, _ = parseCPSChain(string(data))
		}
	})
}
