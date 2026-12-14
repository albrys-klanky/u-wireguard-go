package device_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/albrys-klanky/u-wireguard-go/conn"
	"github.com/albrys-klanky/u-wireguard-go/device"
	"github.com/albrys-klanky/u-wireguard-go/tun"
)

type capturedSend struct {
	offset  int
	payload []byte
}

type spyBind struct {
	conn.Bind
	mu      sync.Mutex
	sends   []capturedSend
	badOff  atomic.Bool
}

func (b *spyBind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	if offset != device.MessageEncapsulatingTransportSize {
		b.badOff.Store(true)
	}
	b.mu.Lock()
	for _, buf := range bufs {
		cp := append([]byte(nil), buf[offset:]...)
		b.sends = append(b.sends, capturedSend{offset: offset, payload: cp})
	}
	b.mu.Unlock()
	return b.Bind.Send(bufs, ep, offset)
}

func (b *spyBind) snapshotSends() []capturedSend {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]capturedSend, len(b.sends))
	copy(out, b.sends)
	return out
}

type headroomCheckTUN struct {
	name       string
	mtu        int
	inbound    chan []byte
	packetsOut chan []byte
	badOffset  atomic.Bool
	done       chan struct{}
}

func (t *headroomCheckTUN) File() *os.File { return nil }

func (t *headroomCheckTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case pkt := <-t.inbound:
		sizes[0] = copy(bufs[0][offset:], pkt)
		return 1, nil
	case <-t.done:
		return 0, os.ErrClosed
	}
}

func (t *headroomCheckTUN) Write(bufs [][]byte, offset int) (int, error) {
	if offset != device.MessageTransportOffsetContent {
		t.badOffset.Store(true)
	}
	for _, b := range bufs {
		if offset > len(b) {
			t.badOffset.Store(true)
			continue
		}
		// Prove preceding 16-byte headroom is writable.
		for j := 0; j < offset; j++ {
			b[j] = 0xAA
		}
		cp := append([]byte(nil), b[offset:]...)
		select {
		case t.packetsOut <- cp:
		case <-t.done:
			return 0, os.ErrClosed
		}
	}
	return len(bufs), nil
}

func (t *headroomCheckTUN) MTU() (int, error)         { return t.mtu, nil }
func (t *headroomCheckTUN) Name() (string, error)     { return t.name, nil }
func (t *headroomCheckTUN) Events() <-chan tun.Event  { return nil }
func (t *headroomCheckTUN) BatchSize() int            { return 1 }
func (t *headroomCheckTUN) Close() error {
	select {
	case <-t.done:
	default:
		close(t.done)
	}
	return nil
}

func buildIPv4UDPPacket(srcIP, dstIP string, payload []byte) []byte {
	total := 20 + 8 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 4<<4 | 5
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], netip.MustParseAddr(srcIP).AsSlice())
	copy(pkt[16:20], netip.MustParseAddr(dstIP).AsSlice())
	binary.BigEndian.PutUint16(pkt[20:22], 12345)
	binary.BigEndian.PutUint16(pkt[22:24], 8080)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	return pkt
}

func buildIPv6UDPPacket(srcIP, dstIP string, payload []byte) []byte {
	udpLen := 8 + len(payload)
	pkt := make([]byte, 40+udpLen)
	pkt[0] = 6 << 4
	binary.BigEndian.PutUint16(pkt[4:6], uint16(udpLen))
	pkt[6] = 17
	pkt[7] = 64
	copy(pkt[8:24], netip.MustParseAddr(srcIP).AsSlice())
	copy(pkt[24:40], netip.MustParseAddr(dstIP).AsSlice())
	binary.BigEndian.PutUint16(pkt[40:42], 12345)
	binary.BigEndian.PutUint16(pkt[42:44], 8080)
	binary.BigEndian.PutUint16(pkt[44:46], uint16(udpLen))
	copy(pkt[48:], payload)
	return pkt
}

func runAWGProfileRoundTrip(t *testing.T, name string, deviceAWG []string, clientPeerExtra []string, serverPeerExtra []string) (*spyBind, *spyBind) {
	t.Helper()
	srvPriv, srvPub := generateTestKeyPair(t)
	cliPriv, cliPub := generateTestKeyPair(t)

	srvTUN := &headroomCheckTUN{name: name + "-srv", mtu: 1380, inbound: make(chan []byte, 64), packetsOut: make(chan []byte, 64), done: make(chan struct{})}
	cliTUN := &headroomCheckTUN{name: name + "-cli", mtu: 1380, inbound: make(chan []byte, 64), packetsOut: make(chan []byte, 64), done: make(chan struct{})}

	srvSpy := &spyBind{Bind: conn.NewStdNetBind(nil)}
	cliSpy := &spyBind{Bind: conn.NewStdNetBind(nil)}

	var logMu sync.Mutex
	var logs strings.Builder
	makeLogger := func(prefix string) *device.Logger {
		write := func(level string) func(string, ...any) {
			return func(format string, args ...any) {
				logMu.Lock()
				fmt.Fprintf(&logs, "[%s %s] "+format+"\n", append([]any{prefix, level}, args...)...)
				logMu.Unlock()
			}
		}
		return &device.Logger{Verbosef: write("DBG"), Errorf: write("ERR")}
	}
	t.Cleanup(func() {
		if t.Failed() {
			logMu.Lock()
			t.Logf("captured logs:\n%s", logs.String())
			logMu.Unlock()
		}
	})

	srvDev := device.NewDevice(context.Background(), srvTUN, srvSpy, makeLogger(name+"-srv"), 2)
	defer srvDev.Close()
	cliDev := device.NewDevice(context.Background(), cliTUN, cliSpy, makeLogger(name+"-cli"), 2)
	defer cliDev.Close()

	srvLines := append([]string{"private_key=" + srvPriv}, deviceAWG...)
	srvLines = append(srvLines, "public_key="+cliPub, "allowed_ip=10.2.0.2/32", "allowed_ip=fd00::2/128")
	srvLines = append(srvLines, serverPeerExtra...)
	if err := srvDev.IpcSet(strings.Join(srvLines, "\n")); err != nil {
		t.Fatalf("%s server IpcSet failed: %v", name, err)
	}
	if err := srvDev.Up(); err != nil {
		t.Fatalf("%s server Up failed: %v", name, err)
	}
	srvPort := devicePort(t, srvDev)

	cliLines := append([]string{"private_key=" + cliPriv}, deviceAWG...)
	cliLines = append(cliLines,
		"public_key="+srvPub,
		fmt.Sprintf("endpoint=127.0.0.1:%d", srvPort),
		"allowed_ip=10.2.0.1/32",
		"allowed_ip=fd00::1/128",
	)
	cliLines = append(cliLines, clientPeerExtra...)
	if err := cliDev.IpcSet(strings.Join(cliLines, "\n")); err != nil {
		t.Fatalf("%s client IpcSet failed: %v", name, err)
	}
	if err := cliDev.Up(); err != nil {
		t.Fatalf("%s client Up failed: %v", name, err)
	}

	// 1. Client -> Server IPv4 via TUN
	msg1 := []byte(name + "-tun-v4")
	cliTUN.inbound <- buildIPv4UDPPacket("10.2.0.2", "10.2.0.1", msg1)
	select {
	case got := <-srvTUN.packetsOut:
		if !bytes.HasSuffix(got, msg1) {
			t.Fatalf("%s IPv4 TUN mismatch: got %x", name, got)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("%s timed out waiting for client->server IPv4 packet", name)
	}

	// 2. Server -> Client IPv6 via TUN
	msg2 := []byte(name + "-tun-v6")
	srvTUN.inbound <- buildIPv6UDPPacket("fd00::1", "fd00::2", msg2)
	select {
	case got := <-cliTUN.packetsOut:
		if !bytes.HasSuffix(got, msg2) {
			t.Fatalf("%s IPv6 TUN mismatch: got %x", name, got)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("%s timed out waiting for server->client IPv6 packet", name)
	}

	// 3. Client -> Server via SagerNet InputPacket (split across slices) + InputPackets
	msg3 := []byte(name + "-input-packet-split")
	pkt3 := buildIPv4UDPPacket("10.2.0.2", "10.2.0.1", msg3)
	cliDev.InputPacket(netip.MustParseAddr("10.2.0.1").AsSlice(), [][]byte{pkt3[:20], pkt3[20:]})
	select {
	case got := <-srvTUN.packetsOut:
		if !bytes.HasSuffix(got, msg3) {
			t.Fatalf("%s InputPacket mismatch: got %x", name, got)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%s timed out waiting for InputPacket", name)
	}

	msg4 := []byte(name + "-input-packets-batch")
	pkt4 := buildIPv6UDPPacket("fd00::2", "fd00::1", msg4)
	unmatched := cliDev.InputPackets([]*device.InputPacketRef{
		{Destination: netip.MustParseAddr("fd00::1").AsSlice(), PacketSlices: [][]byte{pkt4[:40], pkt4[40:]}},
	})
	if len(unmatched) != 0 {
		t.Fatalf("%s InputPackets returned unmatched: %d", name, len(unmatched))
	}
	select {
	case got := <-srvTUN.packetsOut:
		if !bytes.HasSuffix(got, msg4) {
			t.Fatalf("%s InputPackets mismatch: got %x", name, got)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%s timed out waiting for InputPackets", name)
	}

	// 4. Send explicit keepalive and check Bind/TUN invariants.
	srvDev.SendKeepalivesToPeersWithCurrentKeypair()
	if srvTUN.badOffset.Load() || cliTUN.badOffset.Load() {
		t.Fatalf("%s tun.Write received invalid offset != %d", name, device.MessageTransportOffsetContent)
	}
	if srvSpy.badOff.Load() || cliSpy.badOff.Load() {
		t.Fatalf("%s bind.Send received invalid offset != %d", name, device.MessageEncapsulatingTransportSize)
	}

	return cliSpy, srvSpy
}

func TestAWGProfilesAndWARPIsolationE2E(t *testing.T) {
	t.Parallel()

	var hpk [32]byte
	_, _ = rand.Read(hpk[:])
	hpkHex := hex.EncodeToString(hpk[:])

	t.Run("PlainWG", func(t *testing.T) {
		t.Parallel()
		runAWGProfileRoundTrip(t, "plain-wg", nil, []string{"persistent_keepalive_interval=5"}, nil)
	})

	t.Run("AWG10", func(t *testing.T) {
		t.Parallel()
		runAWGProfileRoundTrip(t, "awg-1.0", []string{
			"jc=3", "jmin=30", "jmax=90",
			"s1=15", "s2=20",
			"h1=1001", "h2=1002", "h3=1003", "h4=1004",
		}, nil, nil)
	})

	t.Run("AWG20", func(t *testing.T) {
		t.Parallel()
		runAWGProfileRoundTrip(t, "awg-2.0", []string{
			"jc=3", "jmin=40", "jmax=100",
			"s1=12", "s2=16", "s3=20", "s4=24",
			"h1=1000-2000", "h2=2001-3000", "h3=3001-4000", "h4=4001-5000",
			"i1=<b 0xfeedface><t><r 8>",
			"i2=<rc 12><rd 6>",
		}, nil, nil)
	})

	t.Run("FullAWG31", func(t *testing.T) {
		t.Parallel()
		cliSpy, _ := runAWGProfileRoundTrip(t, "awg-3.1", []string{
			"jc=4", "jmin=24", "jmax=64",
			"s1=16", "s2=16", "s3=16", "s4=16",
			"h1=10000-20000", "h2=20001-30000", "h3=30001-40000", "h4=40001-50000",
			"i1=<b 0xcafebabe><t><r 6>",
			"i2=<rc 10>",
			"i3=<rd 8>",
			"i4=<r 12>",
			"i5=<b 0x0102>",
			"header_protection_key=" + hpkHex,
			"content_padding_addition=16-48",
			"random_trailers=true",
			"disable_cookies=true",
			"rekey_after_time=60",
			"rekey_timeout=2",
			"reject_after_time=120",
			"keepalive_timeout=5",
			"max_handshake_attempts=10",
		}, []string{"persistent_keepalive_interval=5-8"}, nil)

		sends := cliSpy.snapshotSends()
		// First 5 datagrams must be I1..I5, followed by Jc=4 junk, then Initiation.
		if len(sends) < 10 {
			t.Fatalf("expected >= 10 client datagrams (5 I + 4 Jc + initiation + transport), got %d", len(sends))
		}
		if !bytes.HasPrefix(sends[0].payload, []byte{0xca, 0xfe, 0xba, 0xbe}) {
			t.Fatalf("expected I1 static prefix on first datagram, got %x", sends[0].payload)
		}
		if len(sends[2].payload) != 8 {
			t.Fatalf("expected I3 <rd 8> length 8, got %d", len(sends[2].payload))
		}
		if len(sends[3].payload) != 12 {
			t.Fatalf("expected I4 <r 12> length 12, got %d", len(sends[3].payload))
		}
		if !bytes.Equal(sends[4].payload, []byte{0x01, 0x02}) {
			t.Fatalf("expected I5 = 0102, got %x", sends[4].payload)
		}
		for i := 5; i < 9; i++ {
			if len(sends[i].payload) < 24 || len(sends[i].payload) > 64 {
				t.Fatalf("junk packet %d len %d outside [24,64]", i-5, len(sends[i].payload))
			}
		}
	})

	t.Run("DisparatePaddingWideHeadersRandomTrailers", func(t *testing.T) {
		t.Parallel()
		srvPriv, srvPub := generateTestKeyPair(t)
		cliPriv, cliPub := generateTestKeyPair(t)

		srvTUN := &headroomCheckTUN{name: "disp-srv", mtu: 1380, inbound: make(chan []byte, 128), packetsOut: make(chan []byte, 128), done: make(chan struct{})}
		cliTUN := &headroomCheckTUN{name: "disp-cli", mtu: 1380, inbound: make(chan []byte, 128), packetsOut: make(chan []byte, 128), done: make(chan struct{})}

		srvDev := device.NewDevice(context.Background(), srvTUN, conn.NewStdNetBind(nil), device.NewLogger(device.LogLevelError, "disp-srv: "), 2)
		defer srvDev.Close()
		cliDev := device.NewDevice(context.Background(), cliTUN, conn.NewStdNetBind(nil), device.NewLogger(device.LogLevelError, "disp-cli: "), 2)
		defer cliDev.Close()

		awgCfg := []string{
			"s1=17", "s2=23", "s3=12", "s4=31",
			"h1=1000-1500000000",
			"h2=1500000001-2500000000",
			"h3=2500000001-3500000000",
			"h4=3500000001-4294967294",
			"header_protection_key=" + hpkHex,
			"random_trailers=true",
		}

		srvLines := append([]string{"private_key=" + srvPriv}, awgCfg...)
		srvLines = append(srvLines, "public_key="+cliPub, "allowed_ip=10.3.0.2/32")
		if err := srvDev.IpcSet(strings.Join(srvLines, "\n")); err != nil {
			t.Fatal(err)
		}
		if err := srvDev.Up(); err != nil {
			t.Fatal(err)
		}

		cliLines := append([]string{"private_key=" + cliPriv}, awgCfg...)
		cliLines = append(cliLines,
			"public_key="+srvPub,
			fmt.Sprintf("endpoint=127.0.0.1:%d", devicePort(t, srvDev)),
			"allowed_ip=10.3.0.1/32",
		)
		if err := cliDev.IpcSet(strings.Join(cliLines, "\n")); err != nil {
			t.Fatal(err)
		}
		if err := cliDev.Up(); err != nil {
			t.Fatal(err)
		}

		const count = 50
		for i := 0; i < count; i++ {
			// Include payload lengths overlapping s1+148-s4-32 (~102 bytes) and full ~1200B packets.
			payload := bytes.Repeat([]byte{byte(i)}, 60+((i*17)%1000))
			tag := fmt.Sprintf(":pkt-%02d", i)
			copy(payload[len(payload)-len(tag):], tag)
			cliTUN.inbound <- buildIPv4UDPPacket("10.3.0.2", "10.3.0.1", payload)
		}
		for i := 0; i < count; i++ {
			select {
			case <-srvTUN.packetsOut:
			case <-time.After(10 * time.Second):
				t.Fatalf("received only %d/%d packets under disparate S_i + wide H1..H4 + RandomTrailers", i, count)
			}
		}
	})

	t.Run("WARPReservedWithCPSAndJunk", func(t *testing.T) {
		t.Parallel()
		awg := []string{
			"jc=2", "jmin=16", "jmax=16",
			"i1=<b 0xabcdef010203>",
		}
		peerRes := []string{"reserved=0a0b0c"}
		cliSpy, _ := runAWGProfileRoundTrip(t, "warp-reserved", awg, peerRes, peerRes)

		sends := cliSpy.snapshotSends()
		if len(sends) < 4 {
			t.Fatalf("expected >= 4 sends, got %d", len(sends))
		}
		// I1 must remain untouched at [1:4]
		if !bytes.Equal(sends[0].payload, []byte{0xab, 0xcd, 0xef, 0x01, 0x02, 0x03}) {
			t.Fatalf("reserved polluted I1 packet: %x", sends[0].payload)
		}
		// WG initiation (sends[3]) and subsequent transport packets must carry reserved=[0a 0b 0c] at [1:4].
		if len(sends[3].payload) != device.MessageInitiationSize || !bytes.Equal(sends[3].payload[1:4], []byte{0x0a, 0x0b, 0x0c}) {
			t.Fatalf("expected initiation reserved [0a 0b 0c] at [1:4], got %x (len=%d)", sends[3].payload[:4], len(sends[3].payload))
		}
		foundTransportReserved := false
		for _, s := range sends[4:] {
			if len(s.payload) >= device.MessageTransportSize && s.payload[0] == 4 {
				if !bytes.Equal(s.payload[1:4], []byte{0x0a, 0x0b, 0x0c}) {
					t.Fatalf("expected transport reserved [0a 0b 0c], got %x", s.payload[:4])
				}
				foundTransportReserved = true
			}
		}
		if !foundTransportReserved {
			t.Fatal("did not observe any transport packets with reserved bytes")
		}
	})
}
