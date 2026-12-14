/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/albrys-klanky/u-wireguard-go/ipc"
)

type IPCError struct {
	code int64 // error code
	err  error // underlying/wrapped error
}

func (s IPCError) Error() string {
	return fmt.Sprintf("IPC error %d: %v", s.code, s.err)
}

func (s IPCError) Unwrap() error {
	return s.err
}

func (s IPCError) ErrorCode() int64 {
	return s.code
}

func ipcErrorf(code int64, msg string, args ...any) *IPCError {
	return &IPCError{code: code, err: fmt.Errorf(msg, args...)}
}

var byteBufferPool = &sync.Pool{
	New: func() any { return new(bytes.Buffer) },
}

func (device *Device) hasWireMutationAWG() bool {
	return device.loadWireConfig().hasWireMutation()
}

type ipcSetDevice struct {
	dirty                  bool
	jc                     uint32
	jmin                   uint32
	jmax                   uint32
	s1                     uint32
	s2                     uint32
	s3                     uint32
	s4                     uint32
	h1                     UintRange
	h2                     UintRange
	h3                     UintRange
	h4                     UintRange
	ipackets               [5]*cpsChain
	hpk                    HeaderCipherKey
	contentPaddingAddition UintRange
	rekeyAfterTimeSec      UintRange
	rekeyTimeoutSec        UintRange
	rejectAfterTimeSec     UintRange
	keepaliveTimeoutSec    UintRange
	maxHandshakeAttempts   UintRange
	randomTrailers         bool
	disableCookies         bool
}

func newIpcSetDevice(device *Device) *ipcSetDevice {
	cfg := device.loadWireConfig()
	d := &ipcSetDevice{
		jc:                     device.junk.count.Load(),
		jmin:                   device.junk.min.Load(),
		jmax:                   device.junk.max.Load(),
		s1:                     cfg.s1,
		s2:                     cfg.s2,
		s3:                     cfg.s3,
		s4:                     cfg.s4,
		h1:                     cfg.h1,
		h2:                     cfg.h2,
		h3:                     cfg.h3,
		h4:                     cfg.h4,
		contentPaddingAddition: cfg.contentPaddingAddition,
		rekeyAfterTimeSec:      device.timings.rekeyAfterTimeSec.Load(),
		rekeyTimeoutSec:        device.timings.rekeyTimeoutSec.Load(),
		rejectAfterTimeSec:     device.timings.rejectAfterTimeSec.Load(),
		keepaliveTimeoutSec:    device.timings.keepaliveTimeoutSec.Load(),
		maxHandshakeAttempts:   device.timings.maxHandshakeAttempts.Load(),
		randomTrailers:         cfg.randomTrailers,
		disableCookies:         cfg.disableCookies,
	}
	for i := range device.ipackets {
		d.ipackets[i] = device.ipackets[i].Load()
	}
	if cfg.hasHPK {
		d.hpk = cfg.hpk
	}
	return d
}

func (d *ipcSetDevice) hasWireMutation() bool {
	if d.s1 > 0 || d.s2 > 0 || d.s3 > 0 || d.s4 > 0 || d.randomTrailers || !d.hpk.IsZero() {
		return true
	}
	return !d.h1.Equals(UintRange{Min: MessageInitiationType, Max: MessageInitiationType}) ||
		!d.h2.Equals(UintRange{Min: MessageResponseType, Max: MessageResponseType}) ||
		!d.h3.Equals(UintRange{Min: MessageCookieReplyType, Max: MessageCookieReplyType}) ||
		!d.h4.Equals(UintRange{Min: MessageTransportType, Max: MessageTransportType})
}

func (d *ipcSetDevice) validate() error {
	if d.jmax > MaxMessageSize-MessageEncapsulatingTransportSize {
		return fmt.Errorf("jmax (%d) exceeds max UDP payload size (%d)", d.jmax, MaxMessageSize-MessageEncapsulatingTransportSize)
	}
	if d.jmin > d.jmax {
		return fmt.Errorf("jmin (%d) > jmax (%d)", d.jmin, d.jmax)
	}
	if d.jc > 0 && d.jmax == 0 {
		return errors.New("jmax must be > 0 when jc > 0")
	}

	if MessageEncapsulatingTransportSize+int(d.s1)+MessageInitiationSize > MaxMessageSize {
		return fmt.Errorf("s1 (%d) exceeds max handshake initiation message size", d.s1)
	}
	if MessageEncapsulatingTransportSize+int(d.s2)+MessageResponseSize > MaxMessageSize {
		return fmt.Errorf("s2 (%d) exceeds max handshake response message size", d.s2)
	}
	if MessageEncapsulatingTransportSize+int(d.s3)+MessageCookieReplySize > MaxMessageSize {
		return fmt.Errorf("s3 (%d) exceeds max cookie reply message size", d.s3)
	}
	if MessageEncapsulatingTransportSize+int(d.s4)+MessageTransportSize > MaxMessageSize {
		return fmt.Errorf("s4 (%d) exceeds max transport message size", d.s4)
	}

	headers := [4]UintRange{d.h1, d.h2, d.h3, d.h4}
	names := [4]string{"h1", "h2", "h3", "h4"}
	for i := range headers {
		if err := validateHeaderRange(headers[i]); err != nil {
			return fmt.Errorf("invalid %s: %w", names[i], err)
		}
	}
	for i := 0; i < len(headers); i++ {
		for j := i + 1; j < len(headers); j++ {
			if headers[i].Overlap(headers[j]) {
				return fmt.Errorf("header ranges %s (%s) and %s (%s) must not overlap", names[i], headers[i].String(), names[j], headers[j].String())
			}
		}
	}

	if !d.hpk.IsZero() {
		if d.s1 < HeaderCipherNonceSize || d.s2 < HeaderCipherNonceSize || d.s3 < HeaderCipherNonceSize || d.s4 < HeaderCipherNonceSize {
			return fmt.Errorf("header_protection_key requires s1, s2, s3, and s4 to all be >= %d", HeaderCipherNonceSize)
		}
	}

	timerRanges := [5]struct {
		name string
		val  UintRange
	}{
		{"rekey_after_time", d.rekeyAfterTimeSec},
		{"rekey_timeout", d.rekeyTimeoutSec},
		{"reject_after_time", d.rejectAfterTimeSec},
		{"keepalive_timeout", d.keepaliveTimeoutSec},
		{"max_handshake_attempts", d.maxHandshakeAttempts},
	}
	for _, tr := range timerRanges {
		if !tr.val.IsZero() && tr.val.Min == 0 {
			return fmt.Errorf("%s range %q must have min >= 1 when non-zero", tr.name, tr.val.String())
		}
	}
	effectiveRekeyMax := uint32(RekeyAfterTime / time.Second)
	if !d.rekeyAfterTimeSec.IsZero() {
		effectiveRekeyMax = d.rekeyAfterTimeSec.Max
	}
	effectiveRejectMin := uint32(RejectAfterTime / time.Second)
	if !d.rejectAfterTimeSec.IsZero() {
		effectiveRejectMin = d.rejectAfterTimeSec.Min
	}
	if effectiveRekeyMax >= effectiveRejectMin {
		return fmt.Errorf("rekey_after_time max (%ds) must be less than reject_after_time min (%ds)", effectiveRekeyMax, effectiveRejectMin)
	}

	return nil
}

func (d *ipcSetDevice) commit(device *Device) error {
	if !d.dirty {
		return nil
	}
	if err := d.validate(); err != nil {
		return ipcErrorf(ipc.IpcErrorInvalid, "invalid AmneziaWG configuration: %w", err)
	}
	if d.hasWireMutation() && device.hasReserved.Load() {
		return ipcErrorf(ipc.IpcErrorInvalid, "AWG header/padding/HPK/random_trailers cannot be enabled while a peer has non-zero reserved")
	}

	device.junk.count.Store(d.jc)
	device.junk.min.Store(d.jmin)
	device.junk.max.Store(d.jmax)
	for i := range d.ipackets {
		device.ipackets[i].Store(d.ipackets[i])
	}
	nextCfg := &awgWireConfig{
		s1:                     d.s1,
		s2:                     d.s2,
		s3:                     d.s3,
		s4:                     d.s4,
		h1:                     d.h1,
		h2:                     d.h2,
		h3:                     d.h3,
		h4:                     d.h4,
		hpk:                    d.hpk,
		hasHPK:                 !d.hpk.IsZero(),
		contentPaddingAddition: d.contentPaddingAddition,
		randomTrailers:         d.randomTrailers,
		disableCookies:         d.disableCookies,
	}
	device.wireConfig.Store(nextCfg)
	device.timings.rekeyAfterTimeSec.Store(d.rekeyAfterTimeSec)
	device.timings.rekeyTimeoutSec.Store(d.rekeyTimeoutSec)
	device.timings.rejectAfterTimeSec.Store(d.rejectAfterTimeSec)
	device.timings.keepaliveTimeoutSec.Store(d.keepaliveTimeoutSec)
	device.timings.maxHandshakeAttempts.Store(d.maxHandshakeAttempts)
	d.dirty = false
	return nil
}

// IpcGetOperation implements the WireGuard configuration protocol "get" operation.
// See https://www.wireguard.com/xplatform/#configuration-protocol for details.
func (device *Device) IpcGetOperation(w io.Writer) error {
	device.ipcMutex.RLock()
	defer device.ipcMutex.RUnlock()

	buf := byteBufferPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer byteBufferPool.Put(buf)
	sendf := func(format string, args ...any) {
		fmt.Fprintf(buf, format, args...)
		buf.WriteByte('\n')
	}
	keyf := func(prefix string, key *[32]byte) {
		buf.Grow(len(key)*2 + 2 + len(prefix))
		buf.WriteString(prefix)
		buf.WriteByte('=')
		const hexChars = "0123456789abcdef"
		for i := 0; i < len(key); i++ {
			buf.WriteByte(hexChars[key[i]>>4])
			buf.WriteByte(hexChars[key[i]&0xf])
		}
		buf.WriteByte('\n')
	}

	func() {
		// lock required resources

		device.net.RLock()
		defer device.net.RUnlock()

		device.staticIdentity.RLock()
		defer device.staticIdentity.RUnlock()

		device.peers.RLock()
		defer device.peers.RUnlock()

		// serialize device related values

		if !device.staticIdentity.privateKey.IsZero() {
			keyf("private_key", (*[32]byte)(&device.staticIdentity.privateKey))
		}

		if device.net.port != 0 {
			sendf("listen_port=%d", device.net.port)
		}

		if device.net.fwmark != 0 {
			sendf("fwmark=%d", device.net.fwmark)
		}

		if jc := device.junk.count.Load(); jc != 0 {
			sendf("jc=%d", jc)
		}
		if jmin := device.junk.min.Load(); jmin != 0 {
			sendf("jmin=%d", jmin)
		}
		if jmax := device.junk.max.Load(); jmax != 0 {
			sendf("jmax=%d", jmax)
		}
		cfg := device.loadWireConfig()
		if cfg.s1 != 0 {
			sendf("s1=%d", cfg.s1)
		}
		if cfg.s2 != 0 {
			sendf("s2=%d", cfg.s2)
		}
		if cfg.s3 != 0 {
			sendf("s3=%d", cfg.s3)
		}
		if cfg.s4 != 0 {
			sendf("s4=%d", cfg.s4)
		}
		if !cfg.h1.Equals(UintRange{Min: MessageInitiationType, Max: MessageInitiationType}) {
			sendf("h1=%s", cfg.h1.String())
		}
		if !cfg.h2.Equals(UintRange{Min: MessageResponseType, Max: MessageResponseType}) {
			sendf("h2=%s", cfg.h2.String())
		}
		if !cfg.h3.Equals(UintRange{Min: MessageCookieReplyType, Max: MessageCookieReplyType}) {
			sendf("h3=%s", cfg.h3.String())
		}
		if !cfg.h4.Equals(UintRange{Min: MessageTransportType, Max: MessageTransportType}) {
			sendf("h4=%s", cfg.h4.String())
		}
		for i := range device.ipackets {
			if chain := device.ipackets[i].Load(); chain != nil {
				sendf("i%d=%s", i+1, chain.raw)
			}
		}
		if cfg.hasHPK {
			sendf("header_protection_key=%s", cfg.hpk.Hex())
		}
		if !cfg.contentPaddingAddition.IsZero() {
			sendf("content_padding_addition=%s", cfg.contentPaddingAddition.String())
		}
		if cfg.randomTrailers {
			sendf("random_trailers=true")
		}
		if cfg.disableCookies {
			sendf("disable_cookies=true")
		}
		if r := device.timings.rekeyAfterTimeSec.Load(); !r.IsZero() {
			sendf("rekey_after_time=%s", r.String())
		}
		if r := device.timings.rekeyTimeoutSec.Load(); !r.IsZero() {
			sendf("rekey_timeout=%s", r.String())
		}
		if r := device.timings.rejectAfterTimeSec.Load(); !r.IsZero() {
			sendf("reject_after_time=%s", r.String())
		}
		if r := device.timings.keepaliveTimeoutSec.Load(); !r.IsZero() {
			sendf("keepalive_timeout=%s", r.String())
		}
		if r := device.timings.maxHandshakeAttempts.Load(); !r.IsZero() {
			sendf("max_handshake_attempts=%s", r.String())
		}

		for _, peer := range device.peers.keyMap {
			// Serialize peer state.
			peer.handshake.mutex.RLock()
			keyf("public_key", (*[32]byte)(&peer.handshake.remoteStatic))
			keyf("preshared_key", (*[32]byte)(&peer.handshake.presharedKey))
			peer.handshake.mutex.RUnlock()
			sendf("protocol_version=1")
			peer.endpoint.Lock()
			if peer.endpoint.val != nil {
				sendf("endpoint=%s", peer.endpoint.val.DstToString())
			}
			peer.endpoint.Unlock()

			nano := peer.lastHandshakeNano.Load()
			secs := nano / time.Second.Nanoseconds()
			nano %= time.Second.Nanoseconds()

			sendf("last_handshake_time_sec=%d", secs)
			sendf("last_handshake_time_nsec=%d", nano)
			sendf("tx_bytes=%d", peer.txBytes.Load())
			sendf("rx_bytes=%d", peer.rxBytes.Load())
			sendf("persistent_keepalive_interval=%s", peer.persistentKeepaliveInterval.Load().String())
			if res, ok := peer.getReserved(); ok {
				sendf("reserved=%02x%02x%02x", res[0], res[1], res[2])
			}

			device.allowedips.EntriesForPeer(peer, func(prefix netip.Prefix) bool {
				sendf("allowed_ip=%s", prefix.String())
				return true
			})
		}
	}()

	// send lines (does not require resource locks)
	if _, err := w.Write(buf.Bytes()); err != nil {
		return ipcErrorf(ipc.IpcErrorIO, "failed to write output: %w", err)
	}

	return nil
}

// IpcSetOperation implements the WireGuard configuration protocol "set" operation.
// See https://www.wireguard.com/xplatform/#configuration-protocol for details.
func (device *Device) IpcSetOperation(r io.Reader) (err error) {
	device.ipcMutex.Lock()
	defer device.ipcMutex.Unlock()

	defer func() {
		if err != nil {
			device.log.Errorf("%v", err)
		}
	}()

	peer := new(ipcSetPeer)
	devCfg := newIpcSetDevice(device)
	deviceConfig := true
	devCommitted := false

	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			// Blank line means terminate operation.
			if !devCommitted {
				if err := devCfg.commit(device); err != nil {
					return err
				}
				devCommitted = true
			}
			peer.handlePostConfig()
			return nil
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return ipcErrorf(ipc.IpcErrorProtocol, "failed to parse line %q", line)
		}

		if key == "public_key" {
			if !devCommitted {
				if err := devCfg.commit(device); err != nil {
					return err
				}
				devCommitted = true
			}
			if deviceConfig {
				deviceConfig = false
			}
			peer.handlePostConfig()
			// Load/create the peer we are now configuring.
			err := device.handlePublicKeyLine(peer, value)
			if err != nil {
				return err
			}
			continue
		}

		var err error
		if deviceConfig {
			err = device.handleDeviceLine(devCfg, key, value)
		} else {
			err = device.handlePeerLine(peer, key, value)
		}
		if err != nil {
			return err
		}
	}

	if err := scanner.Err(); err != nil {
		return ipcErrorf(ipc.IpcErrorIO, "failed to read input: %w", err)
	}
	if !devCommitted {
		if err := devCfg.commit(device); err != nil {
			return err
		}
	}
	peer.handlePostConfig()
	return nil
}

func (device *Device) handleDeviceLine(devCfg *ipcSetDevice, key, value string) error {
	switch key {
	case "private_key":
		var sk NoisePrivateKey
		err := sk.FromMaybeZeroHex(value)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set private_key: %w", err)
		}
		device.log.Verbosef("UAPI: Updating private key")
		device.SetPrivateKey(sk)

	case "listen_port":
		port, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse listen_port: %w", err)
		}

		// update port and rebind
		device.log.Verbosef("UAPI: Updating listen port")

		device.net.Lock()
		device.net.port = uint16(port)
		device.net.Unlock()

		if err := device.BindUpdate(); err != nil {
			return ipcErrorf(ipc.IpcErrorPortInUse, "failed to set listen_port: %w", err)
		}

	case "fwmark":
		mark, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "invalid fwmark: %w", err)
		}

		device.log.Verbosef("UAPI: Updating fwmark")
		if err := device.BindSetMark(uint32(mark)); err != nil {
			return ipcErrorf(ipc.IpcErrorPortInUse, "failed to update fwmark: %w", err)
		}

	case "replace_peers":
		if value != "true" {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set replace_peers, invalid value: %v", value)
		}
		device.log.Verbosef("UAPI: Removing all peers")
		device.RemoveAllPeers()

	case "jc":
		v, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse jc: %w", err)
		}
		devCfg.jc = uint32(v)
		devCfg.dirty = true

	case "jmin":
		v, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse jmin: %w", err)
		}
		devCfg.jmin = uint32(v)
		devCfg.dirty = true

	case "jmax":
		v, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse jmax: %w", err)
		}
		devCfg.jmax = uint32(v)
		devCfg.dirty = true

	case "s1":
		v, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse s1: %w", err)
		}
		devCfg.s1 = uint32(v)
		devCfg.dirty = true

	case "s2":
		v, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse s2: %w", err)
		}
		devCfg.s2 = uint32(v)
		devCfg.dirty = true

	case "s3":
		v, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse s3: %w", err)
		}
		devCfg.s3 = uint32(v)
		devCfg.dirty = true

	case "s4":
		v, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse s4: %w", err)
		}
		devCfg.s4 = uint32(v)
		devCfg.dirty = true

	case "h1":
		if err := devCfg.h1.FromString(value); err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse h1: %w", err)
		}
		devCfg.dirty = true

	case "h2":
		if err := devCfg.h2.FromString(value); err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse h2: %w", err)
		}
		devCfg.dirty = true

	case "h3":
		if err := devCfg.h3.FromString(value); err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse h3: %w", err)
		}
		devCfg.dirty = true

	case "h4":
		if err := devCfg.h4.FromString(value); err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse h4: %w", err)
		}
		devCfg.dirty = true

	case "i1", "i2", "i3", "i4", "i5":
		chain, err := parseCPSChain(value)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse %s: %w", key, err)
		}
		idx := int(key[1] - '1')
		devCfg.ipackets[idx] = chain
		devCfg.dirty = true

	case "header_protection_key":
		if strings.TrimSpace(value) == "" {
			devCfg.hpk = HeaderCipherKey{}
		} else if err := devCfg.hpk.FromHex(value); err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse header_protection_key: %w", err)
		}
		devCfg.dirty = true

	case "content_padding_addition":
		if err := devCfg.contentPaddingAddition.FromString16(value); err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse content_padding_addition: %w", err)
		}
		devCfg.dirty = true

	case "rekey_after_time":
		if err := devCfg.rekeyAfterTimeSec.FromString16(value); err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse rekey_after_time: %w", err)
		}
		devCfg.dirty = true

	case "rekey_timeout":
		if err := devCfg.rekeyTimeoutSec.FromString16(value); err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse rekey_timeout: %w", err)
		}
		devCfg.dirty = true

	case "reject_after_time":
		if err := devCfg.rejectAfterTimeSec.FromString16(value); err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse reject_after_time: %w", err)
		}
		devCfg.dirty = true

	case "keepalive_timeout":
		if err := devCfg.keepaliveTimeoutSec.FromString16(value); err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse keepalive_timeout: %w", err)
		}
		devCfg.dirty = true

	case "max_handshake_attempts":
		if err := devCfg.maxHandshakeAttempts.FromString16(value); err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse max_handshake_attempts: %w", err)
		}
		devCfg.dirty = true

	case "random_trailers":
		val, err := strconv.ParseBool(value)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse random_trailers: %w", err)
		}
		devCfg.randomTrailers = val
		devCfg.dirty = true

	case "disable_cookies":
		val, err := strconv.ParseBool(value)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to parse disable_cookies: %w", err)
		}
		devCfg.disableCookies = val
		devCfg.dirty = true

	default:
		return ipcErrorf(ipc.IpcErrorInvalid, "invalid UAPI device key: %v", key)
	}

	return nil
}

// An ipcSetPeer is the current state of an IPC set operation on a peer.
type ipcSetPeer struct {
	*Peer        // Peer is the current peer being operated on
	dummy   bool // dummy reports whether this peer is a temporary, placeholder peer
	created bool // new reports whether this is a newly created peer
	pkaOn   bool // pkaOn reports whether the peer had the persistent keepalive turn on
}

func (peer *ipcSetPeer) handlePostConfig() {
	if peer.Peer == nil || peer.dummy {
		return
	}
	if peer.created {
		peer.endpoint.disableRoaming = peer.device.net.brokenRoaming && peer.endpoint.val != nil
	}
	if peer.device.isUp() {
		peer.Start()
		if peer.pkaOn {
			peer.SendKeepalive()
		}
		peer.SendStagedPackets()
	}
}

func (device *Device) handlePublicKeyLine(peer *ipcSetPeer, value string) error {
	// Load/create the peer we are configuring.
	var publicKey NoisePublicKey
	err := publicKey.FromHex(value)
	if err != nil {
		return ipcErrorf(ipc.IpcErrorInvalid, "failed to get peer by public key: %w", err)
	}

	// Ignore peer with the same public key as this device.
	device.staticIdentity.RLock()
	peer.dummy = device.staticIdentity.publicKey.Equals(publicKey)
	device.staticIdentity.RUnlock()

	if peer.dummy {
		peer.Peer = &Peer{}
	} else {
		peer.Peer = device.LookupPeer(publicKey)
	}

	peer.created = peer.Peer == nil
	if peer.created {
		peer.Peer, err = device.NewPeer(publicKey)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to create new peer: %w", err)
		}
		device.log.Verbosef("%v - UAPI: Created", peer.Peer)
	}
	return nil
}

func (device *Device) handlePeerLine(peer *ipcSetPeer, key, value string) error {
	switch key {
	case "update_only":
		// allow disabling of creation
		if value != "true" {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set update only, invalid value: %v", value)
		}
		if peer.created && !peer.dummy {
			device.RemovePeer(peer.handshake.remoteStatic)
			peer.Peer = &Peer{}
			peer.dummy = true
		}

	case "remove":
		// remove currently selected peer from device
		if value != "true" {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set remove, invalid value: %v", value)
		}
		if !peer.dummy {
			device.log.Verbosef("%v - UAPI: Removing", peer.Peer)
			device.RemovePeer(peer.handshake.remoteStatic)
		}
		peer.Peer = &Peer{}
		peer.dummy = true

	case "preshared_key":
		device.log.Verbosef("%v - UAPI: Updating preshared key", peer.Peer)

		peer.handshake.mutex.Lock()
		err := peer.handshake.presharedKey.FromHex(value)
		peer.handshake.mutex.Unlock()

		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set preshared key: %w", err)
		}

	case "endpoint":
		device.log.Verbosef("%v - UAPI: Updating endpoint", peer.Peer)
		endpoint, err := device.net.bind.ParseEndpoint(value)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set endpoint %v: %w", value, err)
		}
		peer.endpoint.Lock()
		defer peer.endpoint.Unlock()
		if !endpointsEqual(peer.endpoint.val, endpoint) {
			peer.udpWindow.Store(DefaultUdpWindow)
		}
		peer.endpoint.val = endpoint

	case "persistent_keepalive_interval":
		device.log.Verbosef("%v - UAPI: Updating persistent keepalive interval", peer.Peer)

		var secs UintRange
		if err := secs.FromString16(value); err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set persistent keepalive interval: %w", err)
		}
		if !secs.IsZero() && secs.Min == 0 {
			return ipcErrorf(ipc.IpcErrorInvalid, "persistent_keepalive_interval range %q must have min >= 1 when non-zero", value)
		}

		old := peer.persistentKeepaliveInterval.Swap(secs)

		// Send immediate keepalive if we're turning it on and before it wasn't on.
		peer.pkaOn = old.IsZero() && !secs.IsZero()

	case "reserved":
		if peer.dummy {
			return nil
		}
		var reserved [3]byte
		trimmed := strings.TrimSpace(value)
		if trimmed != "" {
			decoded, err := hex.DecodeString(trimmed)
			if err != nil || len(decoded) != 3 {
				return ipcErrorf(ipc.IpcErrorInvalid, "failed to set reserved: expected 6 hex chars, got %q", value)
			}
			copy(reserved[:], decoded)
		}
		if reserved != [3]byte{} && device.hasWireMutationAWG() {
			return ipcErrorf(ipc.IpcErrorInvalid, "cannot set non-zero reserved when AWG header, S1-S4 prefix, HPK, or random_trailers are configured")
		}
		peer.setReserved(reserved)
		device.peers.RLock()
		device.recomputeHasReservedLocked()
		device.peers.RUnlock()

	case "replace_allowed_ips":
		device.log.Verbosef("%v - UAPI: Removing all allowedips", peer.Peer)
		if value != "true" {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to replace allowedips, invalid value: %v", value)
		}
		if peer.dummy {
			return nil
		}
		device.allowedips.RemoveByPeer(peer.Peer)

	case "allowed_ip":
		add := true
		verb := "Adding"
		if len(value) > 0 && value[0] == '-' {
			add = false
			verb = "Removing"
			value = value[1:]
		}
		device.log.Verbosef("%v - UAPI: %s allowedip", peer.Peer, verb)
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return ipcErrorf(ipc.IpcErrorInvalid, "failed to set allowed ip: %w", err)
		}
		if peer.dummy {
			return nil
		}
		if add {
			device.allowedips.Insert(prefix, peer.Peer)
		} else {
			device.allowedips.Remove(prefix, peer.Peer)
		}

	case "protocol_version":
		if value != "1" {
			return ipcErrorf(ipc.IpcErrorInvalid, "invalid protocol version: %v", value)
		}

	default:
		return ipcErrorf(ipc.IpcErrorInvalid, "invalid UAPI peer key: %v", key)
	}

	return nil
}

func (device *Device) IpcGet() (string, error) {
	buf := new(strings.Builder)
	if err := device.IpcGetOperation(buf); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func (device *Device) IpcSet(uapiConf string) error {
	return device.IpcSetOperation(strings.NewReader(uapiConf))
}

func (device *Device) IpcHandle(socket net.Conn) {
	defer socket.Close()

	buffered := func(s io.ReadWriter) *bufio.ReadWriter {
		reader := bufio.NewReader(s)
		writer := bufio.NewWriter(s)
		return bufio.NewReadWriter(reader, writer)
	}(socket)

	for {
		op, err := buffered.ReadString('\n')
		if err != nil {
			return
		}

		// handle operation
		switch op {
		case "set=1\n":
			err = device.IpcSetOperation(buffered.Reader)
		case "get=1\n":
			var nextByte byte
			nextByte, err = buffered.ReadByte()
			if err != nil {
				return
			}
			if nextByte != '\n' {
				err = ipcErrorf(ipc.IpcErrorInvalid, "trailing character in UAPI get: %q", nextByte)
				break
			}
			err = device.IpcGetOperation(buffered.Writer)
		default:
			device.log.Errorf("invalid UAPI operation: %v", op)
			return
		}

		// write status
		var status *IPCError
		if err != nil && !errors.As(err, &status) {
			// shouldn't happen
			status = ipcErrorf(ipc.IpcErrorUnknown, "other UAPI error: %w", err)
		}
		if status != nil {
			device.log.Errorf("%v", status)
			fmt.Fprintf(buffered, "errno=%d\n\n", status.ErrorCode())
		} else {
			fmt.Fprintf(buffered, "errno=0\n\n")
		}
		buffered.Flush()
	}
}
