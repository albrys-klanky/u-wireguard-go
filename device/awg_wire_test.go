/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 u-sing-box contributors. All Rights Reserved.
 */

package device

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/albrys-klanky/u-wireguard-go/conn"
	"golang.org/x/crypto/chacha20"
)

func exchangeOnce(t *testing.T, srvTun, cliTun *unitCapturingTUN, n int, payloadSize int) {
	t.Helper()
	for i := 0; i < n; i++ {
		msg := bytes.Repeat([]byte{byte('a' + (i % 26))}, payloadSize)
		pkt := unitIPv4UDPPacket("10.9.0.2", "10.9.0.1", msg)
		cliTun.inbound <- pkt
		select {
		case got := <-srvTun.packetsOut:
			if !bytes.Equal(got, pkt) {
				t.Fatalf("payload mismatch at pkt %d", i)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out exchanging pkt %d", i)
		}
	}
}

func TestAWGWireEffectJunkPackets(t *testing.T) {
	t.Parallel()

	cfg := []string{"jc=5", "jmin=37", "jmax=83"}
	_, _, srvTun, cliTun, _, cliBind, _ := makeInterceptPair(t, "wire-jc", cfg, nil, nil)
	exchangeOnce(t, srvTun, cliTun, 1, 32)

	sends := cliBind.sends()
	if len(sends) < 7 {
		t.Fatalf("expected >= 7 packets (5 junk + initiation + transport), got %d", len(sends))
	}
	seenPayloads := make(map[string]bool)
	for i := 0; i < 5; i++ {
		p := sends[i].payload
		if len(p) < 37 || len(p) > 83 {
			t.Fatalf("junk packet %d len %d outside [37, 83]", i, len(p))
		}
		seenPayloads[string(p)] = true
	}
	if len(seenPayloads) < 4 {
		t.Fatalf("junk payloads unexpectedly non-random: distinct=%d", len(seenPayloads))
	}
	if len(sends[5].payload) != MessageInitiationSize {
		t.Fatalf("expected 148-byte initiation immediately after Jc=5 junk, got %d", len(sends[5].payload))
	}
}

func TestAWGWireEffectCPSPackets(t *testing.T) {
	t.Parallel()

	beforeTs := uint32(time.Now().Unix())
	cfg := []string{
		"jc=2", "jmin=19", "jmax=19",
		"i1=<b 0x47455420>",
		"i2=<t>",
		"i3=<r 24>",
		"i4=<rc 20>",
		"i5=<rd 16>",
	}
	_, cliDev, srvTun, cliTun, _, cliBind, _ := makeInterceptPair(t, "wire-cps", cfg, nil, nil)
	exchangeOnce(t, srvTun, cliTun, 1, 32)
	// Force a second handshake initiation so we verify fresh CPS generation across handshakes.
	cliDev.peers.RLock()
	for _, peer := range cliDev.peers.keyMap {
		peer.handshake.mutex.Lock()
		peer.handshake.lastSentHandshake = time.Time{}
		peer.handshake.mutex.Unlock()
		_ = peer.SendHandshakeInitiation(false)
		break
	}
	cliDev.peers.RUnlock()
	afterTs := uint32(time.Now().Unix())
	time.Sleep(150 * time.Millisecond)

	sends := cliBind.sends()
	// Handshake #1 sends 5 I-packets + 2 Jc + 1 Init = 8; Handshake #2 sends another 8 before transport/response.
	var i3List, i4List, i5List [][]byte
	for i := 0; i+7 < len(sends); i++ {
		if bytes.Equal(sends[i].payload, []byte{0x47, 0x45, 0x54, 0x20}) &&
			len(sends[i+1].payload) == 4 &&
			len(sends[i+2].payload) == 24 &&
			len(sends[i+3].payload) == 20 &&
			len(sends[i+4].payload) == 16 &&
			len(sends[i+5].payload) == 19 &&
			len(sends[i+6].payload) == 19 &&
			len(sends[i+7].payload) == MessageInitiationSize {

			ts := binary.BigEndian.Uint32(sends[i+1].payload)
			if ts+2 < beforeTs || ts > afterTs+2 {
				t.Fatalf("I2 timestamp %d outside window [%d, %d]", ts, beforeTs, afterTs)
			}
			for _, b := range sends[i+3].payload {
				if !((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')) {
					t.Fatalf("I4 <rc 20> produced non-ASCII-letter byte 0x%02x", b)
				}
			}
			for _, b := range sends[i+4].payload {
				if b < '0' || b > '9' {
					t.Fatalf("I5 <rd 16> produced non-digit byte 0x%02x", b)
				}
			}
			i3List = append(i3List, sends[i+2].payload)
			i4List = append(i4List, sends[i+3].payload)
			i5List = append(i5List, sends[i+4].payload)
		}
	}
	if len(i3List) < 2 {
		t.Fatalf("expected >= 2 full I1->I5->Jc->Init sequences on wire, found %d", len(i3List))
	}
	if bytes.Equal(i3List[0], i3List[1]) || bytes.Equal(i4List[0], i4List[1]) || bytes.Equal(i5List[0], i5List[1]) {
		t.Fatal("CPS <r>/<rc>/<rd> segments were static instead of freshly randomized across handshakes")
	}
}

func TestAWGWireEffectS1ToS4H1ToH4AndHPK(t *testing.T) {
	t.Parallel()

	var hpk [32]byte
	if _, err := rand.Read(hpk[:]); err != nil {
		t.Fatal(err)
	}
	hpkHex := hex.EncodeToString(hpk[:])

	s1, s2, s3, s4 := 15, 19, 23, 27
	h1Min, h1Max := uint32(100000), uint32(199999)
	h2Min, h2Max := uint32(200000), uint32(299999)
	h3Min, h3Max := uint32(300000), uint32(399999)
	h4Min, h4Max := uint32(400000), uint32(499999)

	cfg := []string{
		fmt.Sprintf("s1=%d", s1), fmt.Sprintf("s2=%d", s2), fmt.Sprintf("s3=%d", s3), fmt.Sprintf("s4=%d", s4),
		fmt.Sprintf("h1=%d-%d", h1Min, h1Max),
		fmt.Sprintf("h2=%d-%d", h2Min, h2Max),
		fmt.Sprintf("h3=%d-%d", h3Min, h3Max),
		fmt.Sprintf("h4=%d-%d", h4Min, h4Max),
		"header_protection_key=" + hpkHex,
	}
	srvDev, _, srvTun, cliTun, srvBind, cliBind, _ := makeInterceptPair(t, "wire-sh-hpk", cfg, nil, nil)
	// Force server under load immediately so initial handshake triggers an S3+H3+HPK CookieReply too.
	srvDev.rate.underLoadUntil.Store(time.Now().Add(20 * time.Second).UnixNano())

	exchangeOnce(t, srvTun, cliTun, 10, 64)

	unmaskType := func(wire []byte, pad int) (rawType, unmaskedType uint32) {
		rawType = binary.LittleEndian.Uint32(wire[pad : pad+4])
		cip, err := chacha20.NewUnauthenticatedCipher(hpk[:], wire[:HeaderCipherNonceSize])
		if err != nil {
			t.Fatal(err)
		}
		var out [4]byte
		cip.XORKeyStream(out[:], wire[pad:pad+4])
		unmaskedType = binary.LittleEndian.Uint32(out[:])
		return rawType, unmaskedType
	}

	var initSeen, respSeen, cookieSeen int
	transportSeen := 0
	var prevPrefix []byte
	distinctTransportTypes := make(map[uint32]bool)

	for _, rec := range cliBind.sends() {
		p := rec.payload
		if len(p) == s1+MessageInitiationSize {
			rawT, realT := unmaskType(p, s1)
			if rawT == realT || realT < h1Min || realT > h1Max {
				t.Fatalf("Init HPK/H1 mismatch: raw=%d unmasked=%d want [%d,%d]", rawT, realT, h1Min, h1Max)
			}
			initSeen++
		} else if len(p) >= s4+MessageTransportSize {
			rawT, realT := unmaskType(p, s4)
			if rawT == realT || realT < h4Min || realT > h4Max {
				t.Fatalf("Transport HPK/H4 mismatch: raw=%d unmasked=%d want [%d,%d]", rawT, realT, h4Min, h4Max)
			}
			prefix := append([]byte(nil), p[:s4]...)
			if prevPrefix != nil && bytes.Equal(prefix, prevPrefix) {
				t.Fatal("S4 random prefix reused identical bytes across packets")
			}
			prevPrefix = prefix
			distinctTransportTypes[realT] = true
			transportSeen++
		}
	}
	for _, rec := range srvBind.sends() {
		p := rec.payload
		if len(p) == s2+MessageResponseSize {
			rawT, realT := unmaskType(p, s2)
			if rawT == realT || realT < h2Min || realT > h2Max {
				t.Fatalf("Response HPK/H2 mismatch: raw=%d unmasked=%d want [%d,%d]", rawT, realT, h2Min, h2Max)
			}
			respSeen++
		} else if len(p) == s3+MessageCookieReplySize {
			rawT, realT := unmaskType(p, s3)
			if rawT == realT || realT < h3Min || realT > h3Max {
				t.Fatalf("CookieReply HPK/H3 mismatch: raw=%d unmasked=%d want [%d,%d]", rawT, realT, h3Min, h3Max)
			}
			cookieSeen++
		}
	}

	if initSeen == 0 || respSeen == 0 || cookieSeen == 0 || transportSeen < 10 || len(distinctTransportTypes) < 2 {
		t.Fatalf("missing wire observations: init=%d resp=%d cookie=%d transport=%d distinctH4=%d",
			initSeen, respSeen, cookieSeen, transportSeen, len(distinctTransportTypes))
	}
}

func TestAWGWireEffectContentPaddingAdditionAndRandomTrailers(t *testing.T) {
	t.Parallel()

	// Part A: content_padding_addition grows fixed 64B UDP packets (20+8+36=64B IP) by [48, 96] bytes.
	_, _, srvTun1, cliTun1, _, cliBind1, _ := makeInterceptPair(t, "cpa", []string{"s4=16", "content_padding_addition=48-96"}, nil, nil)
	// Base IP length = 64B, WG overhead = 32B + S4(16) = 112B. Adding [48..96] -> [160..208]B (capped by udpWindow=500).
	exchangeOnce(t, srvTun1, cliTun1, 15, 36)

	paddedLengths := make(map[int]bool)
	for _, rec := range cliBind1.sends() {
		if len(rec.payload) != MessageInitiationSize {
			if len(rec.payload) < 16+MessageTransportSize+64+48 || len(rec.payload) > 16+MessageTransportSize+64+96 {
				t.Fatalf("content_padding_addition produced out-of-range wire length %d", len(rec.payload))
			}
			paddedLengths[len(rec.payload)] = true
		}
	}
	if len(paddedLengths) < 3 {
		t.Fatalf("content_padding_addition did not vary wire packet sizes: distinct=%d", len(paddedLengths))
	}

	// Part B: random_trailers lengthens Initiation (>148+S1), Response (>92+S2), and small Transport packets within udpWindow.
	_, _, srvTun2, cliTun2, srvBind2, cliBind2, _ := makeInterceptPair(t, "trailers", []string{"s1=16", "s2=16", "s3=16", "s4=16", "random_trailers=true"}, nil, nil)
	exchangeOnce(t, srvTun2, cliTun2, 12, 36)

	var initTrailers, respTrailers int
	transportSizes := make(map[int]bool)
	for _, rec := range cliBind2.sends() {
		if len(rec.payload) >= 16+MessageTransportSize && binary.LittleEndian.Uint32(rec.payload[16:20]) == MessageTransportType {
			transportSizes[len(rec.payload)] = true
		} else if len(rec.payload) > 16+MessageInitiationSize && binary.LittleEndian.Uint32(rec.payload[16:20]) == MessageInitiationType {
			initTrailers++
		}
	}
	for _, rec := range srvBind2.sends() {
		if len(rec.payload) > 16+MessageResponseSize && binary.LittleEndian.Uint32(rec.payload[16:20]) == MessageResponseType {
			respTrailers++
		}
	}
	if initTrailers == 0 || respTrailers == 0 || len(transportSizes) < 3 {
		t.Fatalf("random_trailers not observed properly: initTrailers=%d respTrailers=%d distinctTransportSizes=%d",
			initTrailers, respTrailers, len(transportSizes))
	}
}

func TestAWGWireEffectTimersAndKeepalives(t *testing.T) {
	t.Parallel()

	// 1. rekey_timeout=1 + max_handshake_attempts=1 against unreachable UDP port stops after bounded retries.
	t.Run("RekeyTimeoutAndMaxAttempts", func(t *testing.T) {
		t.Parallel()
		sk, _ := newPrivateKey()
		peerSk, _ := newPrivateKey()
		peerPk := peerSk.publicKey()

		tunDev := &unitCapturingTUN{inbound: make(chan []byte, 8), packetsOut: make(chan []byte, 8), done: make(chan struct{}), mtu: 1408, name: "timer-retry"}
		spy := &interceptBind{Bind: conn.NewStdNetBind(nil)}
		dev := NewDevice(t.Context(), tunDev, spy, NewLogger(LogLevelError, "retry: "), 1)
		defer dev.Close()

		probeBind := conn.NewStdNetBind(nil)
		_, blackholePort, err := probeBind.Open(0)
		if err != nil {
			t.Fatal(err)
		}
		_ = probeBind.Close()
		cfg := strings.Join([]string{
			"private_key=" + hex.EncodeToString(sk[:]),
			"rekey_timeout=1",
			"max_handshake_attempts=1",
			"public_key=" + hex.EncodeToString(peerPk[:]),
			"endpoint=127.0.0.1:" + strconv.Itoa(int(blackholePort)),
			"allowed_ip=10.9.0.1/32",
		}, "\n")
		if err := dev.IpcSet(cfg); err != nil {
			t.Fatal(err)
		}
		if err := dev.Up(); err != nil {
			t.Fatal(err)
		}
		tunDev.inbound <- unitIPv4UDPPacket("10.9.0.2", "10.9.0.1", []byte("trigger"))
		// Total initiations expected with max_handshake_attempts=1: initial + 2 retries = 3 over ~2.7s, then 0 more after 3.5s.
		time.Sleep(3500 * time.Millisecond)
		at3500 := len(spy.sends())
		time.Sleep(1500 * time.Millisecond)
		at5000 := len(spy.sends())
		if at3500 != 3 || at5000 != 3 {
			t.Fatalf("expected exactly 3 bounded handshake attempts before stopping, got at3.5s=%d at5.0s=%d", at3500, at5000)
		}
	})

	// 2. persistent_keepalive_interval=1 emits periodic keepalives on an idle tunnel.
	t.Run("PersistentKeepalive", func(t *testing.T) {
		t.Parallel()
		_, _, srvTun, cliTun, _, cliBind, _ := makeInterceptPair(t, "timer-pka", []string{"s4=12"}, []string{"persistent_keepalive_interval=1"}, nil)
		exchangeOnce(t, srvTun, cliTun, 1, 32)
		before := len(cliBind.sends())
		time.Sleep(2400 * time.Millisecond)
		after := cliBind.sends()[before:]
		keepaliveCount := 0
		for _, rec := range after {
			if len(rec.payload) == 12+MessageKeepaliveSize {
				keepaliveCount++
			}
		}
		if keepaliveCount < 1 {
			t.Fatalf("expected >= 1 periodic keepalive of len %d in 2.4s, got %d (total after=%d)", 12+MessageKeepaliveSize, keepaliveCount, len(after))
		}
	})

	// 3. rekey_after_time=1 + rekey_timeout=1 triggers a fresh handshake initiation after ~1s of traffic.
	t.Run("RekeyAfterTime", func(t *testing.T) {
		t.Parallel()
		_, _, srvTun, cliTun, _, cliBind, _ := makeInterceptPair(t, "timer-rekey", []string{"rekey_after_time=1", "rekey_timeout=1"}, nil, nil)
		exchangeOnce(t, srvTun, cliTun, 1, 32)
		time.Sleep(1200 * time.Millisecond)
		exchangeOnce(t, srvTun, cliTun, 1, 32)
		time.Sleep(150 * time.Millisecond)

		initCount := 0
		for _, rec := range cliBind.sends() {
			if len(rec.payload) == MessageInitiationSize && binary.LittleEndian.Uint32(rec.payload[:4]) == MessageInitiationType {
				initCount++
			}
		}
		if initCount < 2 {
			t.Fatalf("expected >= 2 handshake initiations after rekey_after_time=1s, got %d", initCount)
		}
	})

	// 4. reject_after_time=2 rejects packets encrypted under an expired keypair and forces re-handshake for new traffic.
	t.Run("RejectAfterTime", func(t *testing.T) {
		t.Parallel()
		_, _, srvTun, cliTun, _, cliBind, _ := makeInterceptPair(t, "timer-reject", []string{"rekey_after_time=1", "reject_after_time=2", "rekey_timeout=1"}, nil, nil)
		exchangeOnce(t, srvTun, cliTun, 1, 32)

		// Capture a valid encrypted packet under the active session immediately (< 1s so no rekey fires yet).
		cliBind.holdAll.Store(true)
		cliTun.inbound <- unitIPv4UDPPacket("10.9.0.2", "10.9.0.1", []byte("PRE_EXPIRY_HELD"))
		var held []packetCaptureRecord
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			held = cliBind.popHeld()
			if len(held) > 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		cliBind.holdAll.Store(false)
		if len(held) == 0 {
			t.Fatal("failed to capture held transport packet before expiry")
		}

		// Stay idle past reject_after_time=2s (rekey_after_time only checks on send/receive, so keypair stays active until expiry), then inject the held packet — server must drop it.
		time.Sleep(2200 * time.Millisecond)
		if err := cliBind.rawInject(held[0].payload, held[0].ep); err != nil {
			t.Fatalf("rawInject held packet: %v", err)
		}
		select {
		case unexpected := <-srvTun.packetsOut:
			t.Fatalf("expired-session packet unexpectedly accepted after reject_after_time=2s: %x", unexpected)
		case <-time.After(150 * time.Millisecond):
		}

		// Sending fresh traffic now triggers a fresh handshake and succeeds.
		exchangeOnce(t, srvTun, cliTun, 1, 32)
		time.Sleep(150 * time.Millisecond)
		initCount := 0
		for _, rec := range cliBind.sends() {
			if len(rec.payload) == MessageInitiationSize && binary.LittleEndian.Uint32(rec.payload[:4]) == MessageInitiationType {
				initCount++
			}
		}
		if initCount < 2 {
			t.Fatalf("expected >= 2 handshake initiations after reject_after_time=2s, got %d", initCount)
		}
	})

	// 5. keepalive_timeout=1 causes server to send passive keepalive ~1s after receiving client data without replying.
	t.Run("PassiveKeepaliveTimeout", func(t *testing.T) {
		t.Parallel()
		_, _, srvTun, cliTun, srvBind, _, _ := makeInterceptPair(t, "timer-ka", []string{"keepalive_timeout=1"}, nil, nil)
		exchangeOnce(t, srvTun, cliTun, 1, 32)
		beforeSrv := len(srvBind.sends())
		time.Sleep(1500 * time.Millisecond)
		foundKeepalive := false
		for _, rec := range srvBind.sends()[beforeSrv:] {
			if len(rec.payload) == MessageKeepaliveSize {
				foundKeepalive = true
				break
			}
		}
		if !foundKeepalive {
			t.Fatal("expected server to emit passive keepalive within 1.5s under keepalive_timeout=1")
		}
	})
}

func TestAWGDisableCookiesWireObservation(t *testing.T) {
	t.Parallel()

	// Note: TestUnderLoadCookieReplyAndDisableCookies in awg_unit_test.go already tests cookieSpyBind;
	// here we also assert raw wire packet type H3 & size S3+64 vs handshake completion.
	for _, disable := range []bool{false, true} {
		srvDev, _, srvTun, cliTun, srvBind, _, _ := makeInterceptPair(t, fmt.Sprintf("dc-%v", disable), []string{
			"s3=18", "h3=77777",
			fmt.Sprintf("disable_cookies=%t", disable),
			"rekey_timeout=1",
		}, nil, nil)
		srvDev.rate.underLoadUntil.Store(time.Now().Add(20 * time.Second).UnixNano())
		exchangeOnce(t, srvTun, cliTun, 1, 32)

		cookieCount := 0
		for _, rec := range srvBind.sends() {
			if len(rec.payload) == 18+MessageCookieReplySize && binary.LittleEndian.Uint32(rec.payload[18:22]) == 77777 {
				cookieCount++
			}
		}
		if !disable && cookieCount == 0 {
			t.Fatal("expected S3+H3 CookieReply packet on wire when disable_cookies=false under load")
		}
		if disable && cookieCount != 0 {
			t.Fatalf("unexpected CookieReply packet (%d) emitted when disable_cookies=true", cookieCount)
		}
		_ = netip.Prefix{}
	}
}

func TestCleanWGWireIdentity(t *testing.T) {
	t.Parallel()

	_, cliDev, srvTun, cliTun, srvBind, cliBind, _ := makeInterceptPair(t, "clean-wg-identity", nil, nil, nil)

	cfg := cliDev.loadWireConfig()
	if cfg.hasHPK || cfg.randomTrailers || !cfg.contentPaddingAddition.IsZero() {
		t.Fatal("default clean WG device unexpectedly enabled AWG obfuscation state")
	}

	mtu := 1380
	if gotMTU, err := cliTun.MTU(); err == nil && gotMTU > 0 {
		mtu = gotMTU
	}

	payloadSizes := []int{17, 36, 64, 128, 300, 700, 1100}
	expectedTransportLens := make(map[int]int, len(payloadSizes))
	for _, udpPayloadLen := range payloadSizes {
		exchangeOnce(t, srvTun, cliTun, 1, udpPayloadLen)
		ipLen := 28 + udpPayloadLen
		wantLen := MessageTransportSize + ipLen + calculatePaddingSize(ipLen, mtu)
		expectedTransportLens[wantLen]++
	}
	time.Sleep(100 * time.Millisecond)

	cliSends := cliBind.sends()
	if len(cliSends) < 1+len(payloadSizes) {
		t.Fatalf("expected at least %d client packets, got %d", 1+len(payloadSizes), len(cliSends))
	}

	// Very first wire packet from client must be raw 148-byte WireGuard Handshake Initiation (type=1, no S1/Jc/I1-I5).
	initPkt := cliSends[0].payload
	if len(initPkt) != MessageInitiationSize || binary.LittleEndian.Uint32(initPkt[:4]) != MessageInitiationType {
		t.Fatalf("unexpected initial packet: len=%d type=%d (want len=%d type=%d)",
			len(initPkt), binary.LittleEndian.Uint32(initPkt[:4]), MessageInitiationSize, MessageInitiationType)
	}

	srvSends := srvBind.sends()
	respCount := 0
	for _, rec := range srvSends {
		p := rec.payload
		if len(p) == MessageResponseSize && binary.LittleEndian.Uint32(p[:4]) == MessageResponseType {
			respCount++
		}
	}
	if respCount == 0 {
		t.Fatalf("expected standard %d-byte Handshake Response (type=%d) from server", MessageResponseSize, MessageResponseType)
	}

	observedData := make(map[int]int)
	for _, rec := range cliSends[1:] {
		p := rec.payload
		if len(p) < 4 {
			t.Fatalf("unexpected short packet length %d", len(p))
		}
		typ := binary.LittleEndian.Uint32(p[:4])
		if typ == MessageInitiationType && len(p) == MessageInitiationSize {
			continue
		}
		if typ != MessageTransportType {
			t.Fatalf("unexpected non-transport packet type %d (len=%d) after initiation", typ, len(p))
		}
		if len(p) == MessageKeepaliveSize {
			continue
		}
		if _, ok := expectedTransportLens[len(p)]; !ok {
			t.Fatalf("clean WG transport wire length %d does not match standard WG padded sizes %v", len(p), expectedTransportLens)
		}
		observedData[len(p)]++
	}
	for wantLen, wantCount := range expectedTransportLens {
		if observedData[wantLen] < wantCount {
			t.Fatalf("missing expected transport packet length %d: got=%d want>=%d", wantLen, observedData[wantLen], wantCount)
		}
	}
}

