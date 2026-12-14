/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/albrys-klanky/u-wireguard-go/conn"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type QueueHandshakeElement struct {
	msgType  uint32
	packet   []byte
	endpoint conn.Endpoint
	buffer   *[MaxMessageSize]byte
}

type QueueInboundElement struct {
	buffer   *[MaxMessageSize]byte
	packet   []byte
	counter  uint64
	keypair  *Keypair
	endpoint conn.Endpoint
	padding  uint32
}

type QueueInboundElementsContainer struct {
	// filling is a one-shot barrier signaling decryption→receive
	// handoff. RoutineReceiveIncoming calls Add(1) before sending the
	// container down the decryption and inbound queues; RoutineDecryption
	// calls Done after decrypting; RoutineSequentialReceiver calls Wait
	// before reading the decrypted packets.
	filling sync.WaitGroup
	elems   []*QueueInboundElement
}

// clearPointers clears elem fields that contain pointers.
// This makes the garbage collector's life easier and
// avoids accidentally keeping other objects around unnecessarily.
// It also reduces the possible collateral damage from use-after-free bugs.
func (elem *QueueInboundElement) clearPointers() {
	elem.buffer = nil
	elem.packet = nil
	elem.keypair = nil
	elem.endpoint = nil
	elem.padding = 0
}

/* Called when a new authenticated message has been received
 *
 * NOTE: Not thread safe, but called by sequential receiver!
 */
func (peer *Peer) keepKeyFreshReceiving() {
	if peer.timers.sentLastMinuteHandshake.Load() {
		return
	}
	rejectAfter := peer.device.rejectAfterTime()
	threshold := rejectAfter - peer.device.keepaliveTimeout() - peer.device.rekeyTimeout()
	if threshold <= 0 {
		threshold = rejectAfter / 2
	}
	keypair := peer.keypairs.Current()
	if keypair != nil && keypair.isInitiator && sinceIncludingSleep(keypair.created) > threshold {
		peer.timers.sentLastMinuteHandshake.Store(true)
		peer.SendHandshakeInitiation(false)
	}
}

func (device *Device) DeterminePacketTypeAndPadding(packet []byte) (canonicalType uint32, wireType uint32, padding uint32, cip *chacha20.Cipher, ok bool) {
	s1 := device.paddings.init.Load()
	s2 := device.paddings.response.Load()
	s3 := device.paddings.cookie.Load()
	s4 := device.paddings.transport.Load()
	h1 := device.headers.init.Load()
	h2 := device.headers.response.Load()
	h3 := device.headers.cookie.Load()
	h4 := device.headers.transport.Load()
	randomTrailers := device.randomTrailers.Load()

	var typeMask uint32
	if device.HasHeaderProtection() {
		if len(packet) < HeaderCipherNonceSize {
			return 0, 0, 0, nil, false
		}
		var err error
		cip, err = device.HeaderProtectionCipher(packet[:HeaderCipherNonceSize])
		if err != nil || cip == nil {
			return 0, 0, 0, nil, false
		}
		var maskBuf [4]byte
		cip.XORKeyStream(maskBuf[:], maskBuf[:])
		typeMask = binary.LittleEndian.Uint32(maskBuf[:])
	}

	readTypeAt := func(pad uint32) (uint32, bool) {
		if len(packet) < int(pad)+4 {
			return 0, false
		}
		return binary.LittleEndian.Uint32(packet[pad:pad+4]) ^ typeMask, true
	}

	matchTransport := false
	var transportWireType uint32
	if t4, hasT4 := readTypeAt(s4); hasT4 && len(packet) >= int(s4)+MessageTransportSize && h4.Contains(t4) {
		matchTransport = true
		transportWireType = t4
		if s1 == s4 && s2 == s4 && s3 == s4 {
			return MessageTransportType, t4, s4, cip, true
		}
	}

	matchHandshake := func(pad uint32, fixedLen int, hdr UintRange, allowTrailer bool) (uint32, bool) {
		if len(packet) < int(pad)+fixedLen {
			return 0, false
		}
		if len(packet) > int(pad)+fixedLen && !allowTrailer {
			return 0, false
		}
		t, hasT := readTypeAt(pad)
		if !hasT || !hdr.Contains(t) {
			return 0, false
		}
		return t, true
	}

	type candidate struct {
		canon    uint32
		wireType uint32
		pad      uint32
	}
	var hsCands [3]candidate
	hsCount := 0
	if wt, hit := matchHandshake(s1, MessageInitiationSize, h1, randomTrailers); hit {
		hsCands[hsCount] = candidate{MessageInitiationType, wt, s1}
		hsCount++
	}
	if wt, hit := matchHandshake(s2, MessageResponseSize, h2, randomTrailers); hit {
		hsCands[hsCount] = candidate{MessageResponseType, wt, s2}
		hsCount++
	}
	if wt, hit := matchHandshake(s3, MessageCookieReplySize, h3, randomTrailers); hit {
		hsCands[hsCount] = candidate{MessageCookieReplyType, wt, s3}
		hsCount++
	}

	if matchTransport && hsCount == 0 {
		return MessageTransportType, transportWireType, s4, cip, true
	}

	if matchTransport && hsCount > 0 {
		// Disambiguate overlapping S_i != S4 candidates using active indexTable membership.
		var receiver uint32
		if cip != nil {
			peekCip, err := device.HeaderProtectionCipher(packet[:HeaderCipherNonceSize])
			if err == nil && peekCip != nil {
				var hdr [MessageTransportOffsetCounter]byte
				peekCip.XORKeyStream(hdr[:], packet[s4:s4+MessageTransportOffsetCounter])
				receiver = binary.LittleEndian.Uint32(hdr[MessageTransportOffsetReceiver:MessageTransportOffsetCounter])
			}
		} else {
			receiver = binary.LittleEndian.Uint32(packet[s4+MessageTransportOffsetReceiver : s4+MessageTransportOffsetCounter])
		}
		if entry := device.indexTable.Lookup(receiver); entry.keypair != nil {
			return MessageTransportType, transportWireType, s4, cip, true
		}
	}

	if hsCount == 1 {
		return hsCands[0].canon, hsCands[0].wireType, hsCands[0].pad, cip, true
	}
	if hsCount > 1 {
		var scratch [MessageInitiationSize]byte
		for i := 0; i < hsCount; i++ {
			cand := hsCands[i]
			switch cand.canon {
			case MessageInitiationType, MessageResponseType:
				msgLen := MessageInitiationSize
				if cand.canon == MessageResponseType {
					msgLen = MessageResponseSize
				}
				msg := scratch[:msgLen]
				copy(msg, packet[cand.pad:int(cand.pad)+msgLen])
				if cip != nil {
					peekCip, err := device.HeaderProtectionCipher(packet[:HeaderCipherNonceSize])
					if err != nil || peekCip == nil {
						continue
					}
					peekCip.XORKeyStream(msg, msg)
				}
				if device.cookieChecker.CheckMAC1(msg) {
					return cand.canon, cand.wireType, cand.pad, cip, true
				}
			case MessageCookieReplyType:
				var receiver uint32
				if cip != nil {
					peekCip, err := device.HeaderProtectionCipher(packet[:HeaderCipherNonceSize])
					if err == nil && peekCip != nil {
						var hdr [MessageTransportOffsetCounter]byte
						peekCip.XORKeyStream(hdr[:], packet[cand.pad:cand.pad+MessageTransportOffsetCounter])
						receiver = binary.LittleEndian.Uint32(hdr[4:8])
					}
				} else {
					receiver = binary.LittleEndian.Uint32(packet[cand.pad+4 : cand.pad+8])
				}
				if entry := device.indexTable.Lookup(receiver); entry.peer != nil {
					return cand.canon, cand.wireType, cand.pad, cip, true
				}
			}
		}
		return hsCands[0].canon, hsCands[0].wireType, hsCands[0].pad, cip, true
	}

	return 0, 0, 0, nil, false
}

/* Receives incoming datagrams for the device
 *
 * Every time the bind is updated a new routine is started for
 * IPv4 and IPv6 (separately)
 */
func (device *Device) RoutineReceiveIncoming(maxBatchSize int, recv conn.ReceiveFunc) {
	recvName := recv.PrettyName()
	defer func() {
		device.log.Verbosef("Routine: receive incoming %s - stopped", recvName)
		device.queue.decryption.wg.Done()
		device.queue.handshake.wg.Done()
		device.net.stopping.Done()
	}()

	device.log.Verbosef("Routine: receive incoming %s - started", recvName)

	// receive datagrams until conn is closed

	var (
		bufsArrs    = make([]*[MaxMessageSize]byte, maxBatchSize)
		bufs        = make([][]byte, maxBatchSize)
		err         error
		sizes       = make([]int, maxBatchSize)
		count       int
		endpoints   = make([]conn.Endpoint, maxBatchSize)
		deathSpiral int
		elemsByPeer = make(map[*Peer]*QueueInboundElementsContainer, maxBatchSize)
	)

	for i := range bufsArrs {
		bufsArrs[i] = device.GetMessageBuffer()
		bufs[i] = bufsArrs[i][:]
	}

	defer func() {
		for i := 0; i < maxBatchSize; i++ {
			if bufsArrs[i] != nil {
				device.PutMessageBuffer(bufsArrs[i])
			}
		}
	}()

	for {
		count, err = recv(bufs, sizes, endpoints)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			device.log.Verbosef("Failed to receive %s packet: %v", recvName, err)
			if errors.Is(err, conn.ErrRebindRequired) {
				device.scheduleBindUpdate()
				return
			}
			if neterr, ok := err.(net.Error); ok && !neterr.Temporary() {
				return
			}
			if deathSpiral < 10 {
				deathSpiral++
				time.Sleep(time.Second / 3)
				continue
			}
			return
		}
		deathSpiral = 0

		// handle each packet in the batch
		for i, size := range sizes[:count] {
			if size < MinMessageSize {
				continue
			}

			packet := bufsArrs[i][:size]
			if device.hasReserved.Load() {
				clear(packet[1:4])
			}

			msgType, wireType, padding, cip, ok := device.DeterminePacketTypeAndPadding(packet)
			if !ok {
				device.log.Verbosef("Received message with unknown type")
				continue
			}

			packet = packet[padding:]
			if cip != nil {
				var headerLen int
				switch msgType {
				case MessageTransportType:
					headerLen = MessageTransportHeaderSize
				case MessageInitiationType:
					headerLen = MessageInitiationSize
				case MessageResponseType:
					headerLen = MessageResponseSize
				case MessageCookieReplyType:
					headerLen = MessageCookieReplySize
				}
				binary.LittleEndian.PutUint32(packet[:4], wireType)
				cip.XORKeyStream(packet[4:headerLen], packet[4:headerLen])
			}

			switch msgType {

			// check if transport

			case MessageTransportType:

				// check size

				if len(packet) < MessageTransportSize {
					continue
				}

				// lookup key pair

				receiver := binary.LittleEndian.Uint32(
					packet[MessageTransportOffsetReceiver:MessageTransportOffsetCounter],
				)
				value := device.indexTable.Lookup(receiver)
				keypair := value.keypair
				if keypair == nil {
					continue
				}

				// check keypair expiry

				if sinceIncludingSleep(keypair.created) > device.rejectAfterTime() {
					continue
				}

				// create work element
				peer := value.peer
				elem := device.GetInboundElement()
				elem.packet = packet
				elem.buffer = bufsArrs[i]
				elem.keypair = keypair
				elem.endpoint = endpoints[i]
				elem.counter = 0
				elem.padding = padding

				elemsForPeer, ok := elemsByPeer[peer]
				if !ok {
					elemsForPeer = device.GetInboundElementsContainer()
					elemsByPeer[peer] = elemsForPeer
				}
				elemsForPeer.elems = append(elemsForPeer.elems, elem)
				bufsArrs[i] = device.GetMessageBuffer()
				bufs[i] = bufsArrs[i][:]
				continue

			// otherwise it is a fixed size & handshake related packet

			case MessageInitiationType:
				if len(packet) < MessageInitiationSize {
					continue
				}
				packet = packet[:MessageInitiationSize]

			case MessageResponseType:
				if len(packet) < MessageResponseSize {
					continue
				}
				packet = packet[:MessageResponseSize]

			case MessageCookieReplyType:
				if len(packet) < MessageCookieReplySize {
					continue
				}
				packet = packet[:MessageCookieReplySize]

			default:
				device.log.Verbosef("Received message with unknown type")
				continue
			}

			select {
			case device.queue.handshake.c <- QueueHandshakeElement{
				msgType:  msgType,
				buffer:   bufsArrs[i],
				packet:   packet,
				endpoint: endpoints[i],
			}:
				bufsArrs[i] = device.GetMessageBuffer()
				bufs[i] = bufsArrs[i][:]
			default:
			}
		}
		for peer, elemsContainer := range elemsByPeer {
			if peer.isRunning.Load() {
				elemsContainer.filling.Add(1)
				peer.queue.inbound.c <- elemsContainer
				device.queue.decryption.c <- elemsContainer
			} else {
				for _, elem := range elemsContainer.elems {
					device.PutMessageBuffer(elem.buffer)
					device.PutInboundElement(elem)
				}
				device.PutInboundElementsContainer(elemsContainer)
			}
			delete(elemsByPeer, peer)
		}
	}
}

func (device *Device) RoutineDecryption(id int) {
	var nonce [chacha20poly1305.NonceSize]byte

	defer device.log.Verbosef("Routine: decryption worker %d - stopped", id)
	device.log.Verbosef("Routine: decryption worker %d - started", id)

	for elemsContainer := range device.queue.decryption.c {
		for _, elem := range elemsContainer.elems {
			// split message into fields
			counter := elem.packet[MessageTransportOffsetCounter:MessageTransportOffsetContent]
			content := elem.packet[MessageTransportOffsetContent:]

			// decrypt and release to consumer
			var err error
			elem.counter = binary.LittleEndian.Uint64(counter)
			// copy counter to nonce
			binary.LittleEndian.PutUint64(nonce[0x4:0xc], elem.counter)
			elem.packet, err = elem.keypair.receive.Open(
				content[:0],
				nonce[:],
				content,
				nil,
			)
			if err != nil {
				elem.packet = nil
			}
		}
		elemsContainer.filling.Done()
	}
}

/* Handles incoming packets related to handshake
 */
func (device *Device) RoutineHandshake(id int) {
	defer func() {
		device.log.Verbosef("Routine: handshake worker %d - stopped", id)
		device.queue.encryption.wg.Done()
	}()
	device.log.Verbosef("Routine: handshake worker %d - started", id)

	for elem := range device.queue.handshake.c {

		// handle cookie fields and ratelimiting

		switch elem.msgType {

		case MessageCookieReplyType:

			// unmarshal packet

			var reply MessageCookieReply
			err := reply.unmarshal(elem.packet)
			if err != nil {
				device.log.Verbosef("Failed to decode cookie reply")
				goto skip
			}

			// lookup peer from index

			entry := device.indexTable.Lookup(reply.Receiver)

			if entry.peer == nil {
				goto skip
			}

			// consume reply

			if peer := entry.peer; peer.isRunning.Load() {
				device.log.Verbosef("Receiving cookie response from %s", elem.endpoint.DstToString())
				if !peer.cookieGenerator.ConsumeReply(&reply) {
					device.log.Verbosef("Could not decrypt invalid cookie response")
				}
			}

			goto skip

		case MessageInitiationType, MessageResponseType:

			// check mac fields and maybe ratelimit

			if !device.cookieChecker.CheckMAC1(elem.packet) {
				device.log.Verbosef("Received packet with invalid mac1")
				goto skip
			}

			// endpoints destination address is the source of the datagram

			if !device.disableCookies.Load() && device.IsUnderLoad() {

				// verify MAC2 field

				if !device.cookieChecker.CheckMAC2(elem.packet, elem.endpoint.DstToBytes()) {
					device.SendHandshakeCookie(&elem)
					goto skip
				}

				// check ratelimiter

				if !device.rate.limiter.Allow(elem.endpoint.DstIP()) {
					goto skip
				}
			}

		default:
			device.log.Errorf("Invalid packet ended up in the handshake queue")
			goto skip
		}

		// handle handshake initiation/response content

		switch elem.msgType {
		case MessageInitiationType:

			// unmarshal

			var msg MessageInitiation
			err := msg.unmarshal(elem.packet)
			if err != nil {
				device.log.Errorf("Failed to decode initiation message")
				goto skip
			}

			// consume initiation

			peer := device.ConsumeMessageInitiation(&msg, elem.endpoint)
			if peer == nil {
				device.log.Verbosef("Received invalid initiation message from %s", elem.endpoint.DstToString())
				goto skip
			}

			// update timers

			peer.timersAnyAuthenticatedPacketTraversal()
			peer.timersAnyAuthenticatedPacketReceived()

			// update endpoint
			peer.SetEndpointFromPacket(elem.endpoint)

			device.log.Verbosef("%v - Received handshake initiation", peer)
			peer.rxBytes.Add(uint64(len(elem.packet)))

			peer.SendHandshakeResponse()

		case MessageResponseType:

			// unmarshal

			var msg MessageResponse
			err := msg.unmarshal(elem.packet)
			if err != nil {
				device.log.Errorf("Failed to decode response message")
				goto skip
			}

			// consume response

			peer := device.ConsumeMessageResponse(&msg)
			if peer == nil {
				device.log.Verbosef("Received invalid response message from %s", elem.endpoint.DstToString())
				goto skip
			}

			// update endpoint
			peer.SetEndpointFromPacket(elem.endpoint)

			device.log.Verbosef("%v - Received handshake response", peer)
			peer.rxBytes.Add(uint64(len(elem.packet)))

			// update timers

			peer.timersAnyAuthenticatedPacketTraversal()
			peer.timersAnyAuthenticatedPacketReceived()

			// derive keypair

			err = peer.BeginSymmetricSession()
			if err != nil {
				device.log.Errorf("%v - Failed to derive keypair: %v", peer, err)
				goto skip
			}

			peer.timersSessionDerived()
			peer.timersHandshakeComplete()
			peer.SendPriorityMessage()
			peer.SendKeepalive()
		}
	skip:
		device.PutMessageBuffer(elem.buffer)
	}
}

func (peer *Peer) RoutineSequentialReceiver(maxBatchSize int) {
	device := peer.device
	defer func() {
		device.log.Verbosef("%v - Routine: sequential receiver - stopped", peer)
		peer.stopping.Done()
	}()
	device.log.Verbosef("%v - Routine: sequential receiver - started", peer)

	bufs := make([][]byte, 0, maxBatchSize)

	for elemsContainer := range peer.queue.inbound.c {
		if elemsContainer == nil {
			return
		}
		peer.processInboundContainer(elemsContainer, bufs[:0])
	}
}

// processInboundContainer waits for the decryption routine to finish
// filling elemsContainer, then writes the valid packets to the TUN
// device and returns the container to the pool.
//
// scratch is a length-0 slice used to assemble the per-packet buffers
// passed to tun.device.Write; its backing array is reused across calls.
func (peer *Peer) processInboundContainer(elemsContainer *QueueInboundElementsContainer, scratch [][]byte) {
	// Invariants from RoutineSequentialReceiver; all should be unreachable.
	if len(scratch) != 0 || cap(scratch) == 0 {
		panic(fmt.Sprintf("processInboundContainer: scratch must be empty with non-zero cap; got len=%d cap=%d",
			len(scratch), cap(scratch)))
	}
	if cap(scratch) < len(elemsContainer.elems) {
		panic(fmt.Sprintf("processInboundContainer: scratch cap %d < elems %d",
			cap(scratch), len(elemsContainer.elems)))
	}

	device := peer.device
	defer device.PutInboundElementsContainer(elemsContainer)

	// Wait for RoutineDecryption to finish filling the container. After
	// Wait returns we have happens-before with that goroutine and are the
	// sole owner of the container until Put hands it back to the pool.
	elemsContainer.filling.Wait()
	elems := elemsContainer.elems

	validTailPacket := -1
	dataPacketReceived := false
	rxBytesLen := uint64(0)
	for i, elem := range elems {
		if elem.packet == nil {
			// decryption failed
			continue
		}

		if !elem.keypair.replayFilter.ValidateCounter(elem.counter, RejectAfterMessages) {
			continue
		}

		validTailPacket = i
		if peer.ReceivedWithKeypair(elem.keypair) {
			peer.SetEndpointFromPacket(elem.endpoint)
			peer.timersHandshakeComplete()
			peer.SendPriorityMessage()
			peer.SendStagedPackets()
		}
		if ep, ok := elem.endpoint.(conn.PeerAwareEndpoint); ok {
			ep.FromPeer(peer.handshake.remoteStatic)
		}
		rxBytesLen += uint64(len(elem.packet) + MinMessageSize)
		peer.updateUDPWindow(int(elem.padding) + MessageTransportHeaderSize + len(elem.packet))

		if len(elem.packet) == 0 || (elem.packet[0] == 0 && isZero(elem.packet)) {
			device.log.Verbosef("%v - Receiving keepalive packet", peer)
			continue
		}
		dataPacketReceived = true

		switch elem.packet[0] >> 4 {
		case 4:
			if len(elem.packet) < ipv4.HeaderLen {
				continue
			}
			field := elem.packet[IPv4offsetTotalLength : IPv4offsetTotalLength+2]
			length := binary.BigEndian.Uint16(field)
			if int(length) > len(elem.packet) || int(length) < ipv4.HeaderLen {
				continue
			}
			elem.packet = elem.packet[:length]
			src := elem.packet[IPv4offsetSrc : IPv4offsetSrc+net.IPv4len]
			srcAddr, _ := netip.AddrFromSlice(src)
			if !peer.AllowedPeerSourceIP(srcAddr) {
				device.log.Verbosef("IPv4 packet with disallowed source address from %v", peer)
				continue
			}

		case 6:
			if len(elem.packet) < ipv6.HeaderLen {
				continue
			}
			field := elem.packet[IPv6offsetPayloadLength : IPv6offsetPayloadLength+2]
			length := binary.BigEndian.Uint16(field)
			length += ipv6.HeaderLen
			if int(length) > len(elem.packet) {
				continue
			}
			elem.packet = elem.packet[:length]
			src := elem.packet[IPv6offsetSrc : IPv6offsetSrc+net.IPv6len]
			srcAddr, _ := netip.AddrFromSlice(src)
			if !peer.AllowedPeerSourceIP(srcAddr) {
				device.log.Verbosef("IPv6 packet with disallowed source address from %v", peer)
				continue
			}

		default:
			device.log.Verbosef("Packet with invalid IP version from %v", peer)
			continue
		}

		scratch = append(scratch, elem.buffer[int(elem.padding):int(elem.padding)+MessageTransportOffsetContent+len(elem.packet)])
	}

	peer.rxBytes.Add(rxBytesLen)
	if validTailPacket >= 0 {
		peer.SetEndpointFromPacket(elems[validTailPacket].endpoint)
		peer.keepKeyFreshReceiving()
		peer.timersAnyAuthenticatedPacketTraversal()
		peer.timersAnyAuthenticatedPacketReceived()
	}
	if dataPacketReceived {
		peer.timersDataReceived()
	}
	if len(scratch) > 0 {
		_, err := device.tun.device.Write(scratch, MessageTransportOffsetContent)
		if err != nil && !device.isClosed() {
			device.log.Errorf("Failed to write packets to TUN device: %v", err)
		}
	}
	for _, elem := range elems {
		device.PutMessageBuffer(elem.buffer)
		device.PutInboundElement(elem)
	}
}
