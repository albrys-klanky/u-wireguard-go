package device

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/albrys-klanky/u-wireguard-go/conn"
	"github.com/albrys-klanky/u-wireguard-go/tun"
)

func TestUintRangeParseAndBehavior(t *testing.T) {
	t.Parallel()

	cases := []struct {
		input   string
		max     uint64
		want    UintRange
		wantErr bool
	}{
		{"25", 65535, UintRange{25, 25}, false},
		{"10-20", 65535, UintRange{10, 20}, false},
		{"0", 65535, UintRange{0, 0}, false},
		{"(off)", 65535, UintRange{0, 0}, false},
		{"", 65535, UintRange{0, 0}, false},
		{"20-10", 65535, UintRange{}, true},
		{"-10", 65535, UintRange{}, true},
		{"10-", 65535, UintRange{}, true},
		{"abc", 65535, UintRange{}, true},
		{"65536", 65535, UintRange{}, true},
		{"1-4294967295", 1<<32 - 1, UintRange{1, 1<<32 - 1}, false},
		{"1-4294967296", 1<<32 - 1, UintRange{}, true},
	}

	for _, tc := range cases {
		got, err := ParseUintRange(tc.input, tc.max)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ParseUintRange(%q) succeeded (%+v), want error", tc.input, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseUintRange(%q) unexpected error: %v", tc.input, err)
		}
		if !got.Equals(tc.want) {
			t.Fatalf("ParseUintRange(%q) = %+v, want %+v", tc.input, got, tc.want)
		}
	}

	r := UintRange{Min: 100, Max: 120}
	for i := 0; i < 200; i++ {
		v := r.PickOne()
		if !r.Contains(v) {
			t.Fatalf("PickOne() = %d outside [%d,%d]", v, r.Min, r.Max)
		}
	}
	if !(UintRange{10, 20}).Overlap(UintRange{20, 30}) {
		t.Fatal("expected boundary overlap [10,20] & [20,30]")
	}
	if (UintRange{10, 19}).Overlap(UintRange{20, 30}) {
		t.Fatal("unexpected overlap [10,19] & [20,30]")
	}
}

func TestCPSParseAndGenerate(t *testing.T) {
	t.Parallel()

	chain, err := parseCPSChain("")
	if err != nil || chain != nil {
		t.Fatalf("empty CPS chain: got (%v, %v), want (nil, nil)", chain, err)
	}

	raw := "<b 0xdeadbeef><t><r 16><rc 8><rd 6>"
	chain, err = parseCPSChain(raw)
	if err != nil {
		t.Fatalf("parseCPSChain valid failed: %v", err)
	}
	expectedLen := 4 + 4 + 16 + 8 + 6
	pkt, err := chain.Generate()
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if len(pkt) != MessageEncapsulatingTransportSize+expectedLen {
		t.Fatalf("len(pkt) = %d, want %d", len(pkt), MessageEncapsulatingTransportSize+expectedLen)
	}
	payload := pkt[MessageEncapsulatingTransportSize:]
	if hex.EncodeToString(payload[:4]) != "deadbeef" {
		t.Fatalf("static prefix = %x, want deadbeef", payload[:4])
	}
	ts := binary.BigEndian.Uint32(payload[4:8])
	now := uint32(time.Now().Unix())
	if ts < now-10 || ts > now+10 {
		t.Fatalf("timestamp %d far from now %d", ts, now)
	}
	for _, b := range payload[24:32] {
		if !((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')) {
			t.Fatalf("<rc> produced non-alpha byte %q", b)
		}
	}
	for _, b := range payload[32:38] {
		if b < '0' || b > '9' {
			t.Fatalf("<rd> produced non-digit byte %q", b)
		}
	}

	invalid := []string{
		"abc<r 4>",
		"<r 4>xyz",
		"<>",
		"<r 0>",
		"<r 1001>",
		"<rc 0>",
		"<rd 1001>",
		"<b deadbeef>",
		"<b 0xabc>",
		"<b 0x>",
		"<t 123>",
		"<unknown 5>",
		"<b 0x01<r 2>>",
	}
	for _, s := range invalid {
		if _, err := parseCPSChain(s); err == nil {
			t.Fatalf("parseCPSChain(%q) succeeded, expected error", s)
		}
	}
}

type nopTUN struct {
	done chan struct{}
}

func (n *nopTUN) File() *os.File                         { return nil }
func (n *nopTUN) Read([][]byte, []int, int) (int, error) { <-n.done; return 0, os.ErrClosed }
func (n *nopTUN) Write([][]byte, int) (int, error)       { return 0, nil }
func (n *nopTUN) MTU() (int, error)                      { return 1408, nil }
func (n *nopTUN) Name() (string, error)                  { return "nop", nil }
func (n *nopTUN) Events() <-chan tun.Event               { return nil }
func (n *nopTUN) BatchSize() int                         { return 1 }
func (n *nopTUN) Close() error {
	select {
	case <-n.done:
	default:
		close(n.done)
	}
	return nil
}

func newUnitDevice(t *testing.T) (*Device, NoisePrivateKey, NoisePublicKey) {
	t.Helper()
	sk, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.publicKey()
	dev := NewDevice(t.Context(), &nopTUN{done: make(chan struct{})}, conn.NewStdNetBind(nil), NewLogger(LogLevelSilent, ""), 1)
	t.Cleanup(dev.Close)
	return dev, sk, pk
}

func TestUAPIValidationAndMutualExclusion(t *testing.T) {
	t.Parallel()

	dev, sk, _ := newUnitDevice(t)
	peerSk, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peerPk := peerSk.publicKey()
	hpk := make([]byte, 32)
	_, _ = rand.Read(hpk)
	hpkHex := hex.EncodeToString(hpk)

	// Valid full AWG 3.1 config round-trip.
	validUAPI := strings.Join([]string{
		"private_key=" + hex.EncodeToString(sk[:]),
		"jc=4",
		"jmin=40",
		"jmax=120",
		"s1=15",
		"s2=15",
		"s3=15",
		"s4=15",
		"h1=100-200",
		"h2=201-300",
		"h3=301-400",
		"h4=401-500",
		"i1=<b 0x47455420><r 8>",
		"i2=<t><rc 4>",
		"header_protection_key=" + hpkHex,
		"content_padding_addition=16-64",
		"rekey_after_time=90-110",
		"rekey_timeout=3-4",
		"reject_after_time=150",
		"keepalive_timeout=8",
		"max_handshake_attempts=12",
		"random_trailers=true",
		"disable_cookies=true",
		"public_key=" + hex.EncodeToString(peerPk[:]),
		"persistent_keepalive_interval=20-30",
		"allowed_ip=10.0.0.2/32",
	}, "\n")
	if err := dev.IpcSet(validUAPI); err != nil {
		t.Fatalf("valid IpcSet failed: %v", err)
	}
	got, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet failed: %v", err)
	}
	for _, wantLine := range []string{
		"jc=4",
		"jmin=40",
		"jmax=120",
		"s1=15",
		"h1=100-200",
		"h4=401-500",
		"i1=<b 0x47455420><r 8>",
		"header_protection_key=" + hpkHex,
		"content_padding_addition=16-64",
		"random_trailers=true",
		"disable_cookies=true",
		"rekey_after_time=90-110",
		"persistent_keepalive_interval=20-30",
	} {
		if !strings.Contains(got, wantLine+"\n") {
			t.Fatalf("IpcGet missing %q in:\n%s", wantLine, got)
		}
	}

	// Non-zero reserved must be rejected while AWG wire mutations are active.
	if err := dev.IpcSet("public_key=" + hex.EncodeToString(peerPk[:]) + "\nreserved=010203"); err == nil {
		t.Fatal("expected error setting non-zero reserved when AWG wire mutations active")
	}

	// Overlapping header ranges must fail atomically without clobbering existing h1.
	if err := dev.IpcSet("h1=250-350"); err == nil {
		t.Fatal("expected error on overlapping h1 & h2")
	}
	if !dev.headers.init.Load().Equals(UintRange{100, 200}) {
		t.Fatalf("failed IpcSet modified device.headers.init to %+v", dev.headers.init.Load())
	}

	// h1=0 must fail.
	if err := dev.IpcSet("h1=0"); err == nil {
		t.Fatal("expected error on h1=0")
	}

	// HPK with S1 < 12 must fail.
	if err := dev.IpcSet("s1=11"); err == nil {
		t.Fatal("expected error when HPK active and s1=11 < 12")
	}

	// jmin > jmax and jc > 0 && jmax == 0 must fail.
	if err := dev.IpcSet("jmin=200\njmax=100"); err == nil {
		t.Fatal("expected error for jmin > jmax")
	}
	if err := dev.IpcSet("jc=2\njmin=0\njmax=0"); err == nil {
		t.Fatal("expected error for jc > 0 and jmax == 0")
	}

	// Clearing AWG wire mutations unlocks reserved, and allows Jc + I1 alongside reserved.
	if err := dev.IpcSet(strings.Join([]string{
		"s1=0", "s2=0", "s3=0", "s4=0",
		"h1=1", "h2=2", "h3=3", "h4=4",
		"header_protection_key=",
		"random_trailers=false",
		"public_key=" + hex.EncodeToString(peerPk[:]),
		"reserved=a1b2c3",
	}, "\n")); err != nil {
		t.Fatalf("clearing wire mutations and setting reserved failed: %v", err)
	}
	if !dev.hasReserved.Load() {
		t.Fatal("expected dev.hasReserved = true")
	}

	// Attempting to re-enable s1 or custom h1 while peer has reserved must fail.
	for _, conflicting := range []string{"s1=15", "s4=1", "h1=10", "random_trailers=true", "s1=12\ns2=12\ns3=12\ns4=12\nheader_protection_key=" + hpkHex} {
		if err := dev.IpcSet(conflicting); err == nil {
			t.Fatalf("expected conflict error applying %q while reserved peer exists", conflicting)
		}
	}

	// replace_peers=true resets hasReserved and permits AWG wire mutations again.
	if err := dev.IpcSet("replace_peers=true\ns1=15\npublic_key=" + hex.EncodeToString(peerPk[:]) + "\nallowed_ip=10.0.0.2/32"); err != nil {
		t.Fatalf("replace_peers + AWG re-enable failed: %v", err)
	}
	if dev.hasReserved.Load() {
		t.Fatal("expected dev.hasReserved = false after replace_peers=true")
	}
}

type unitCapturingTUN struct {
	name       string
	mtu        int
	inbound    chan []byte
	packetsOut chan []byte
	done       chan struct{}
}

func (u *unitCapturingTUN) File() *os.File { return nil }

func (u *unitCapturingTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case pkt := <-u.inbound:
		sizes[0] = copy(bufs[0][offset:], pkt)
		return 1, nil
	case <-u.done:
		return 0, os.ErrClosed
	}
}

func (u *unitCapturingTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		cp := append([]byte(nil), b[offset:]...)
		select {
		case u.packetsOut <- cp:
		case <-u.done:
			return 0, os.ErrClosed
		}
	}
	return len(bufs), nil
}

func (u *unitCapturingTUN) MTU() (int, error)        { return u.mtu, nil }
func (u *unitCapturingTUN) Name() (string, error)    { return u.name, nil }
func (u *unitCapturingTUN) Events() <-chan tun.Event { return nil }
func (u *unitCapturingTUN) BatchSize() int           { return 1 }
func (u *unitCapturingTUN) Close() error {
	select {
	case <-u.done:
	default:
		close(u.done)
	}
	return nil
}

type cookieSpyBind struct {
	conn.Bind
	dev        *Device
	cookieSent atomic.Bool
}

func (b *cookieSpyBind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	for _, buf := range bufs {
		p := buf[offset:]
		if canon, _, _, _, ok := b.dev.DeterminePacketTypeAndPadding(p); ok && canon == MessageCookieReplyType {
			b.cookieSent.Store(true)
		}
	}
	return b.Bind.Send(bufs, ep, offset)
}

func unitIPv4UDPPacket(srcIP, dstIP string, payload []byte) []byte {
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

func TestUnderLoadCookieReplyAndDisableCookies(t *testing.T) {
	t.Parallel()

	serverSk, _ := newPrivateKey()
	clientSk, _ := newPrivateKey()
	serverPk := serverSk.publicKey()
	clientPk := clientSk.publicKey()
	var hpk [32]byte
	_, _ = rand.Read(hpk[:])
	hpkHex := hex.EncodeToString(hpk[:])

	runCookieScenario := func(disableCookies bool) bool {
		srvTun := &unitCapturingTUN{inbound: make(chan []byte, 16), packetsOut: make(chan []byte, 16), done: make(chan struct{}), mtu: 1408, name: "srv"}
		cliTun := &unitCapturingTUN{inbound: make(chan []byte, 16), packetsOut: make(chan []byte, 16), done: make(chan struct{}), mtu: 1408, name: "cli"}

		srvSpy := &cookieSpyBind{Bind: conn.NewStdNetBind(nil)}
		srvDev := NewDevice(t.Context(), srvTun, srvSpy, NewLogger(LogLevelError, "srv: "), 1)
		srvSpy.dev = srvDev
		defer srvDev.Close()

		cliDev := NewDevice(t.Context(), cliTun, conn.NewStdNetBind(nil), NewLogger(LogLevelError, "cli: "), 1)
		defer cliDev.Close()

		commonAWG := []string{
			"s1=14", "s2=18", "s3=22", "s4=26",
			"h1=100-150", "h2=200-250", "h3=300-350", "h4=400-450",
			"header_protection_key=" + hpkHex,
			"random_trailers=true",
		}
		if disableCookies {
			commonAWG = append(commonAWG, "disable_cookies=true")
		}

		srvConf := append([]string{"private_key=" + hex.EncodeToString(serverSk[:])}, commonAWG...)
		srvConf = append(srvConf, "public_key="+hex.EncodeToString(clientPk[:]), "allowed_ip=10.1.0.2/32")
		if err := srvDev.IpcSet(strings.Join(srvConf, "\n")); err != nil {
			t.Fatal(err)
		}
		if err := srvDev.Up(); err != nil {
			t.Fatal(err)
		}

		srvDev.net.RLock()
		srvPort := srvDev.net.port
		srvDev.net.RUnlock()

		// Force server under load so CookieReply behavior is deterministically exercised.
		srvDev.rate.underLoadUntil.Store(time.Now().Add(30 * time.Second).UnixNano())

		cliConf := append([]string{"private_key=" + hex.EncodeToString(clientSk[:])}, commonAWG...)
		cliConf = append(cliConf,
			"rekey_timeout=1",
			"public_key="+hex.EncodeToString(serverPk[:]),
			"endpoint=127.0.0.1:"+strconv.Itoa(int(srvPort)),
			"allowed_ip=10.1.0.1/32",
		)
		if err := cliDev.IpcSet(strings.Join(cliConf, "\n")); err != nil {
			t.Fatal(err)
		}
		if err := cliDev.Up(); err != nil {
			t.Fatal(err)
		}

		pkt := unitIPv4UDPPacket("10.1.0.2", "10.1.0.1", []byte("cookie-test-payload"))
		cliTun.inbound <- pkt
		select {
		case got := <-srvTun.packetsOut:
			if string(got[len(got)-len("cookie-test-payload"):]) != "cookie-test-payload" {
				t.Fatalf("unexpected payload %q", got)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for packet with disableCookies=%v", disableCookies)
		}

		return srvSpy.cookieSent.Load()
	}

	if !runCookieScenario(false) {
		t.Fatal("expected server under load to send S3+H3+HPK+RandomTrailers CookieReply when disable_cookies=false")
	}
	if runCookieScenario(true) {
		t.Fatal("expected server under load NOT to send CookieReply when disable_cookies=true")
	}
}
