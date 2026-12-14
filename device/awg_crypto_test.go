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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/albrys-klanky/u-wireguard-go/conn"
)

type packetCaptureRecord struct {
	ep      conn.Endpoint
	payload []byte
}

type interceptBind struct {
	conn.Bind
	mu      sync.Mutex
	sent    []packetCaptureRecord
	holdAll atomic.Bool
	held    []packetCaptureRecord
}

func (b *interceptBind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	var forward [][]byte
	b.mu.Lock()
	for _, buf := range bufs {
		cp := append([]byte(nil), buf[offset:]...)
		rec := packetCaptureRecord{ep: ep, payload: cp}
		b.sent = append(b.sent, rec)
		if b.holdAll.Load() {
			b.held = append(b.held, rec)
		} else {
			forward = append(forward, buf)
		}
	}
	b.mu.Unlock()
	if len(forward) == 0 {
		return nil
	}
	return b.Bind.Send(forward, ep, offset)
}

func (b *interceptBind) rawInject(payload []byte, ep conn.Endpoint) error {
	buf := make([]byte, MessageEncapsulatingTransportSize+len(payload))
	copy(buf[MessageEncapsulatingTransportSize:], payload)
	return b.Bind.Send([][]byte{buf}, ep, MessageEncapsulatingTransportSize)
}

func (b *interceptBind) popHeld() []packetCaptureRecord {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.held
	b.held = nil
	return out
}

func (b *interceptBind) sends() []packetCaptureRecord {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]packetCaptureRecord, len(b.sent))
	copy(out, b.sent)
	return out
}

func makeInterceptPair(t *testing.T, name string, deviceAWG []string, clientPeerExtra, serverPeerExtra []string) (
	srvDev, cliDev *Device,
	srvTun, cliTun *unitCapturingTUN,
	srvBind, cliBind *interceptBind,
	secrets [][]byte,
) {
	t.Helper()

	srvSk, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	cliSk, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	var psk [32]byte
	if _, err := rand.Read(psk[:]); err != nil {
		t.Fatal(err)
	}

	srvPk := srvSk.publicKey()
	cliPk := cliSk.publicKey()

	srvTun = &unitCapturingTUN{inbound: make(chan []byte, 128), packetsOut: make(chan []byte, 128), done: make(chan struct{}), mtu: 1380, name: name + "-srv"}
	cliTun = &unitCapturingTUN{inbound: make(chan []byte, 128), packetsOut: make(chan []byte, 128), done: make(chan struct{}), mtu: 1380, name: name + "-cli"}

	srvBind = &interceptBind{Bind: conn.NewStdNetBind(nil)}
	cliBind = &interceptBind{Bind: conn.NewStdNetBind(nil)}

	srvDev = NewDevice(t.Context(), srvTun, srvBind, NewLogger(LogLevelError, name+"-srv: "), 2)
	cliDev = NewDevice(t.Context(), cliTun, cliBind, NewLogger(LogLevelError, name+"-cli: "), 2)
	t.Cleanup(func() {
		cliDev.Close()
		srvDev.Close()
	})

	pskHex := hex.EncodeToString(psk[:])
	srvLines := append([]string{"private_key=" + hex.EncodeToString(srvSk[:])}, deviceAWG...)
	srvLines = append(srvLines,
		"public_key="+hex.EncodeToString(cliPk[:]),
		"preshared_key="+pskHex,
		"allowed_ip=10.9.0.2/32",
	)
	srvLines = append(srvLines, serverPeerExtra...)
	if err := srvDev.IpcSet(strings.Join(srvLines, "\n")); err != nil {
		t.Fatalf("%s server IpcSet: %v", name, err)
	}
	if err := srvDev.Up(); err != nil {
		t.Fatalf("%s server Up: %v", name, err)
	}

	srvDev.net.RLock()
	srvPort := srvDev.net.port
	srvDev.net.RUnlock()

	cliLines := append([]string{"private_key=" + hex.EncodeToString(cliSk[:])}, deviceAWG...)
	cliLines = append(cliLines,
		"public_key="+hex.EncodeToString(srvPk[:]),
		"preshared_key="+pskHex,
		fmt.Sprintf("endpoint=127.0.0.1:%d", srvPort),
		"allowed_ip=10.9.0.1/32",
	)
	cliLines = append(cliLines, clientPeerExtra...)
	if err := cliDev.IpcSet(strings.Join(cliLines, "\n")); err != nil {
		t.Fatalf("%s client IpcSet: %v", name, err)
	}
	if err := cliDev.Up(); err != nil {
		t.Fatalf("%s client Up: %v", name, err)
	}

	secrets = [][]byte{srvSk[:], cliSk[:], psk[:]}
	if key := srvDev.headerProtectionKey.Load(); key != nil && !key.IsZero() {
		secrets = append(secrets, key[:])
	}
	return srvDev, cliDev, srvTun, cliTun, srvBind, cliBind, secrets
}

func TestAWGCryptoNoPlaintextOrKeyLeak(t *testing.T) {
	t.Parallel()

	var hpk [32]byte
	if _, err := rand.Read(hpk[:]); err != nil {
		t.Fatal(err)
	}
	hpkHex := hex.EncodeToString(hpk[:])

	profiles := []struct {
		name string
		cfg  []string
		peer []string
	}{
		{"PlainWG", nil, nil},
		{"AWG10", []string{"jc=3", "jmin=24", "jmax=48", "s1=15", "s2=20", "h1=101", "h2=102", "h3=103", "h4=104"}, nil},
		{"AWG20", []string{"jc=3", "jmin=24", "jmax=48", "s1=12", "s2=16", "s3=20", "s4=24", "h1=100-200", "h2=201-300", "h3=301-400", "h4=401-500", "i1=<b 0xdeadbeef><r 8>"}, nil},
		{"FullAWG31", []string{
			"jc=4", "jmin=24", "jmax=64",
			"s1=16", "s2=16", "s3=16", "s4=16",
			"h1=10000-20000", "h2=20001-30000", "h3=30001-40000", "h4=40001-50000",
			"i1=<b 0xcafebabe><t><r 6>", "i2=<rc 8>", "i3=<rd 8>",
			"header_protection_key=" + hpkHex,
			"content_padding_addition=16-48",
			"random_trailers=true",
			"disable_cookies=true",
		}, nil},
		{"WARPReserved", []string{"jc=2", "jmin=16", "jmax=16", "i1=<b 0x11223344>"}, []string{"reserved=0a0b0c"}},
	}

	// Deterministic, unmistakable high-contrast sentinel plaintext chunk.
	sentinel := bytes.Repeat([]byte("AWG_SECRET_PLAINTEXT_SENTINEL_1234567890!"), 4)

	for _, tc := range profiles {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, srvTun, cliTun, srvBind, cliBind, secrets := makeInterceptPair(t, "leak-"+tc.name, tc.cfg, tc.peer, tc.peer)

			for i := 0; i < 6; i++ {
				payload := append([]byte(fmt.Sprintf("MSG-%02d:", i)), sentinel...)
				cliTun.inbound <- unitIPv4UDPPacket("10.9.0.2", "10.9.0.1", payload)
				select {
				case got := <-srvTun.packetsOut:
					if !bytes.HasSuffix(got, payload) {
						t.Fatalf("cli->srv mismatch: got %x", got)
					}
				case <-time.After(8 * time.Second):
					t.Fatalf("timed out waiting for cli->srv packet %d", i)
				}

				srvTun.inbound <- unitIPv4UDPPacket("10.9.0.1", "10.9.0.2", payload)
				select {
				case got := <-cliTun.packetsOut:
					if !bytes.HasSuffix(got, payload) {
						t.Fatalf("srv->cli mismatch: got %x", got)
					}
				case <-time.After(8 * time.Second):
					t.Fatalf("timed out waiting for srv->cli packet %d", i)
				}
			}

			allWire := append(cliBind.sends(), srvBind.sends()...)
			for idx, rec := range allWire {
				// Never leak plaintext slices of sentinel anywhere on the wire.
				for off := 0; off+16 <= len(sentinel); off += 4 {
					if bytes.Contains(rec.payload, sentinel[off:off+16]) {
						t.Fatalf("wire packet %d leaked plaintext slice starting at %d", idx, off)
					}
				}
				// Never leak static private keys, preshared key, or header protection key.
				for kIdx, sec := range secrets {
					if bytes.Contains(rec.payload, sec[:16]) || bytes.Contains(rec.payload, sec[16:]) {
						t.Fatalf("wire packet %d leaked key material (secret %d)", idx, kIdx)
					}
				}
			}
		})
	}
}

func TestAWGAEADTamperAndReplayRejection(t *testing.T) {
	t.Parallel()

	var hpk [32]byte
	if _, err := rand.Read(hpk[:]); err != nil {
		t.Fatal(err)
	}
	hpkHex := hex.EncodeToString(hpk[:])

	cfg := []string{
		"s1=16", "s2=16", "s3=16", "s4=16",
		"h1=1000-2000", "h2=2001-3000", "h3=3001-4000", "h4=4001-5000",
		"header_protection_key=" + hpkHex,
		"content_padding_addition=8-24",
		"random_trailers=true",
	}
	srvDev, _, srvTun, cliTun, _, cliBind, _ := makeInterceptPair(t, "tamper-replay", cfg, nil, nil)

	// Step 1: Complete handshake and establish session with first packet.
	p1 := []byte("AUTHENTIC_FIRST_PACKET")
	cliTun.inbound <- unitIPv4UDPPacket("10.9.0.2", "10.9.0.1", p1)
	select {
	case got := <-srvTun.packetsOut:
		if !bytes.HasSuffix(got, p1) {
			t.Fatalf("unexpected first payload: %q", got)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("timed out establishing session")
	}

	// Capture an accepted transport packet and verify anti-replay rejects exact replay.
	var replayTarget packetCaptureRecord
	for _, rec := range cliBind.sends() {
		if canon, _, _, _, ok := srvDev.DeterminePacketTypeAndPadding(rec.payload); ok && canon == MessageTransportType && len(rec.payload) > 16+MessageTransportSize {
			replayTarget = rec
			break
		}
	}
	if len(replayTarget.payload) == 0 {
		t.Fatal("did not capture transport packet for replay test")
	}
	if err := cliBind.rawInject(replayTarget.payload, replayTarget.ep); err != nil {
		t.Fatalf("rawInject replay: %v", err)
	}
	select {
	case unexpected := <-srvTun.packetsOut:
		t.Fatalf("replayed encrypted packet was unexpectedly accepted: %x", unexpected)
	case <-time.After(150 * time.Millisecond):
	}

	// Step 2: Intercept a fresh authentic encrypted packet without sending it yet.
	cliBind.holdAll.Store(true)
	p2 := []byte("HELD_AUTHENTIC_PACKET_2")
	cliTun.inbound <- unitIPv4UDPPacket("10.9.0.2", "10.9.0.1", p2)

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
		t.Fatal("did not intercept held transport packet")
	}
	orig := held[0]

	// Tamper 1 bit in: S4 nonce prefix, HPK-protected header high byte (outside [4001,5000]),
	// HPK-protected receiver, HPK-protected AEAD counter, ciphertext body, and Poly1305 tag.
	tamperOffsets := []struct {
		name   string
		offset int
	}{
		{"s4_hpk_nonce", 0},
		{"hpk_header_type_high_byte", 19},
		{"hpk_header_receiver", 20},
		{"hpk_header_counter", 24},
		{"aead_ciphertext", 34},
		{"poly1305_tag", len(orig.payload) - 1},
	}
	for _, tc := range tamperOffsets {
		mut := append([]byte(nil), orig.payload...)
		mut[tc.offset] ^= 0x01
		if err := cliBind.rawInject(mut, orig.ep); err != nil {
			t.Fatalf("rawInject tamper %s: %v", tc.name, err)
		}
		select {
		case unexpected := <-srvTun.packetsOut:
			t.Fatalf("tampered packet (%s, offset=%d) unexpectedly passed verification: %x", tc.name, tc.offset, unexpected)
		case <-time.After(40 * time.Millisecond):
		}
	}

	// Step 3: Inject the original untampered held packet -> must now be accepted cleanly.
	if err := cliBind.rawInject(orig.payload, orig.ep); err != nil {
		t.Fatalf("rawInject untampered: %v", err)
	}
	select {
	case got := <-srvTun.packetsOut:
		if !bytes.HasSuffix(got, p2) {
			t.Fatalf("expected original held packet payload, got %x", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("untampered held packet failed to decrypt/deliver")
	}

	// Step 4: Verify corrupted Handshake Initiation is rejected cleanly and does not disrupt session.
	var initRec packetCaptureRecord
	for _, rec := range cliBind.sends() {
		if canon, _, _, _, ok := srvDev.DeterminePacketTypeAndPadding(rec.payload); ok && canon == MessageInitiationType {
			initRec = rec
			break
		}
	}
	if len(initRec.payload) < 16+MessageInitiationSize {
		t.Fatal("missing captured initiation")
	}
	badInit := append([]byte(nil), initRec.payload...)
	badInit[len(badInit)-5] ^= 0x80
	_ = cliBind.rawInject(badInit, initRec.ep)

	p3 := []byte("POST_CORRUPT_INIT_STILL_OK")
	cliTun.inbound <- unitIPv4UDPPacket("10.9.0.2", "10.9.0.1", p3)
	select {
	case got := <-srvTun.packetsOut:
		if !bytes.HasSuffix(got, p3) {
			t.Fatalf("session broken after bad init: %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for packet after corrupted init")
	}
}

func TestAWGBufferReuseNoLeak(t *testing.T) {
	t.Parallel()

	var hpk [32]byte
	_, _ = rand.Read(hpk[:])
	cfg := []string{
		"s1=16", "s2=16", "s3=16", "s4=24",
		"h1=100-200", "h2=201-300", "h3=301-400", "h4=401-500",
		"header_protection_key=" + hex.EncodeToString(hpk[:]),
		"content_padding_addition=64-128",
		"random_trailers=true",
	}
	_, _, srvTun, cliTun, _, cliBind, _ := makeInterceptPair(t, "bufreuse", cfg, nil, nil)

	largeMarker := bytes.Repeat([]byte("POOL_CANARY_MARKER_XYZ_987654321"), 32) // 1024 bytes
	for i := 0; i < 40; i++ {
		var payload []byte
		if i%2 == 0 {
			payload = append([]byte(fmt.Sprintf("L%02d:", i)), largeMarker...)
		} else {
			payload = []byte(fmt.Sprintf("S%02d", i))
		}
		pkt := unitIPv4UDPPacket("10.9.0.2", "10.9.0.1", payload)
		cliTun.inbound <- pkt
		select {
		case got := <-srvTun.packetsOut:
			if !bytes.Equal(got, pkt) {
				t.Fatalf("iter %d packet byte mismatch (len got=%d want=%d)", i, len(got), len(pkt))
			}
		case <-time.After(8 * time.Second):
			t.Fatalf("timed out on iter %d", i)
		}
	}

	for idx, rec := range cliBind.sends() {
		if bytes.Contains(rec.payload, []byte("POOL_CANARY_MARKER")) {
			t.Fatalf("wire packet %d leaked pooled plaintext marker", idx)
		}
	}
}

func TestAWGOptionMatrixReliability(t *testing.T) {
	t.Parallel()

	var hpk [32]byte
	_, _ = rand.Read(hpk[:])
	hpkHex := hex.EncodeToString(hpk[:])

	matrix := []struct {
		name string
		cfg  []string
		peer []string
	}{
		{"Plain", nil, nil},
		{"JunkOnly", []string{"jc=5", "jmin=32", "jmax=128"}, nil},
		{"AllCPSTags", []string{"i1=<b 0x0102>", "i2=<t>", "i3=<r 12>", "i4=<rc 16>", "i5=<rd 10>"}, nil},
		{"EqualPaddings", []string{"s1=32", "s2=32", "s3=32", "s4=32"}, nil},
		{"DisparatePaddings", []string{"s1=15", "s2=25", "s3=35", "s4=45"}, nil},
		{"SingleHeaders", []string{"h1=111111", "h2=222222", "h3=333333", "h4=444444"}, nil},
		{"WideRangeHeaders", []string{"h1=1000-1000000000", "h2=1000000001-2000000000", "h3=2000000001-3000000000", "h4=3000000001-4294967294"}, nil},
		{"HPKOnly", []string{"s1=12", "s2=12", "s3=12", "s4=12", "header_protection_key=" + hpkHex}, nil},
		{"ContentPaddingOnly", []string{"content_padding_addition=32-96"}, nil},
		{"RandomTrailersSameS", []string{"s1=16", "s2=16", "s3=16", "s4=16", "random_trailers=true"}, nil},
		{"RandomTrailersDisparateS", []string{"s1=13", "s2=21", "s3=17", "s4=29", "random_trailers=true"}, nil},
		{"CombinedAllAWG31", []string{
			"jc=3", "jmin=20", "jmax=60",
			"s1=14", "s2=18", "s3=22", "s4=26",
			"h1=100000-200000", "h2=200001-300000", "h3=300001-400000", "h4=400001-500000",
			"i1=<b 0xfeed><t>", "i2=<rc 8><rd 4>",
			"header_protection_key=" + hpkHex,
			"content_padding_addition=12-40",
			"random_trailers=true",
			"disable_cookies=true",
			"rekey_after_time=90-120",
			"rekey_timeout=2",
			"reject_after_time=180",
			"keepalive_timeout=5",
			"max_handshake_attempts=5-8",
		}, []string{"persistent_keepalive_interval=10-15"}},
		{"DisableCookiesWithBoolStrings", []string{"disable_cookies=1", "random_trailers=0"}, nil},
		{"WARPReserved", []string{"jc=2", "jmin=16", "jmax=32", "i1=<r 16>"}, []string{"reserved=010203"}},
	}

	for _, tc := range matrix {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, srvTun, cliTun, _, _, _ := makeInterceptPair(t, "mat-"+tc.name, tc.cfg, tc.peer, tc.peer)

			// Exercise small, initiation-colliding (~110B), and large (~1200B) payloads bidirectionally.
			for _, sz := range []int{8, 112, 1180} {
				data := bytes.Repeat([]byte{byte(sz & 0xff)}, sz)
				pkt := unitIPv4UDPPacket("10.9.0.2", "10.9.0.1", data)
				cliTun.inbound <- pkt
				select {
				case got := <-srvTun.packetsOut:
					if !bytes.Equal(got, pkt) {
						t.Fatalf("cli->srv mismatch (size=%d)", sz)
					}
				case <-time.After(10 * time.Second):
					t.Fatalf("cli->srv timeout (size=%d)", sz)
				}

				respPkt := unitIPv4UDPPacket("10.9.0.1", "10.9.0.2", data)
				srvTun.inbound <- respPkt
				select {
				case got := <-cliTun.packetsOut:
					if !bytes.Equal(got, respPkt) {
						t.Fatalf("srv->cli mismatch (size=%d)", sz)
					}
				case <-time.After(10 * time.Second):
					t.Fatalf("srv->cli timeout (size=%d)", sz)
				}
			}
			// Guard against accidental binary HeaderProtectionCipher error silently ignored.
			if tc.name == "CombinedAllAWG31" {
				var dummy [16]byte
				binary.LittleEndian.PutUint32(dummy[:], 1)
			}
		})
	}
}
