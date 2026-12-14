/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"crypto/cipher"
	"sync"
	"sync/atomic"
	"time"

	"github.com/albrys-klanky/u-wireguard-go/replay"
)

/* Due to limitations in Go and /x/crypto there is currently
 * no way to ensure that key material is securely ereased in memory.
 *
 * Since this may harm the forward secrecy property,
 * we plan to resolve this issue; whenever Go allows us to do so.
 */

type Keypair struct {
	sendNonce           atomic.Uint64
	send                cipher.AEAD
	receive             cipher.AEAD
	replayFilter        replay.Filter
	isInitiator         bool
	created             time.Time
	localIndex          uint32
	remoteIndex         uint32
	rekeyAfter          time.Duration
	rejectAfter         time.Duration
	lastMinuteThreshold time.Duration
}

func (kp *Keypair) rekeyAfterTime() time.Duration {
	if kp != nil && kp.rekeyAfter > 0 {
		return kp.rekeyAfter
	}
	return RekeyAfterTime
}

func (kp *Keypair) rejectAfterTime() time.Duration {
	if kp != nil && kp.rejectAfter > 0 {
		return kp.rejectAfter
	}
	return RejectAfterTime
}

func (kp *Keypair) lastMinuteHandshakeThreshold() time.Duration {
	if kp != nil && kp.lastMinuteThreshold > 0 {
		return kp.lastMinuteThreshold
	}
	return RejectAfterTime - KeepaliveTimeout - RekeyTimeout
}

type Keypairs struct {
	sync.RWMutex
	current  *Keypair
	previous *Keypair
	next     atomic.Pointer[Keypair]
}

func (kp *Keypairs) Current() *Keypair {
	kp.RLock()
	defer kp.RUnlock()
	return kp.current
}

func (device *Device) DeleteKeypair(key *Keypair) {
	if key != nil {
		device.indexTable.Delete(key.localIndex)
	}
}
