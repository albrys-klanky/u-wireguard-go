/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"crypto/subtle"
	"encoding/hex"
	"errors"

	"golang.org/x/crypto/chacha20"
)

const HeaderCipherNonceSize = chacha20.NonceSize // 12 bytes

type HeaderCipherKey [32]byte

func (k HeaderCipherKey) IsZero() bool {
	var zero HeaderCipherKey
	return subtle.ConstantTimeCompare(k[:], zero[:]) == 1
}

func (k *HeaderCipherKey) FromHex(src string) error {
	return loadExactHex(k[:], src)
}

func (k HeaderCipherKey) Hex() string {
	return hex.EncodeToString(k[:])
}

func (device *Device) HeaderProtectionCipher(nonce []byte) (*chacha20.Cipher, error) {
	key := device.headerProtectionKey.Load()
	if key == nil || key.IsZero() {
		return nil, nil
	}
	if len(nonce) < HeaderCipherNonceSize {
		return nil, errors.New("header protection nonce shorter than 12 bytes")
	}
	return chacha20.NewUnauthenticatedCipher(key[:], nonce[:HeaderCipherNonceSize])
}

func (device *Device) HasHeaderProtection() bool {
	key := device.headerProtectionKey.Load()
	return key != nil && !key.IsZero()
}
