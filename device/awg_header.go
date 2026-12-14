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

type awgWireConfig struct {
	s1, s2, s3, s4         uint32
	h1, h2, h3, h4         UintRange
	hpk                    HeaderCipherKey
	hasHPK                 bool
	contentPaddingAddition UintRange
	randomTrailers         bool
	disableCookies         bool
}

var defaultWireConfig = &awgWireConfig{
	h1: UintRange{Min: MessageInitiationType, Max: MessageInitiationType},
	h2: UintRange{Min: MessageResponseType, Max: MessageResponseType},
	h3: UintRange{Min: MessageCookieReplyType, Max: MessageCookieReplyType},
	h4: UintRange{Min: MessageTransportType, Max: MessageTransportType},
}

func (device *Device) loadWireConfig() *awgWireConfig {
	if cfg := device.wireConfig.Load(); cfg != nil {
		return cfg
	}
	return defaultWireConfig
}

func (cfg *awgWireConfig) headerProtectionCipher(nonce []byte) (*chacha20.Cipher, error) {
	if cfg == nil || !cfg.hasHPK {
		return nil, nil
	}
	if len(nonce) < HeaderCipherNonceSize {
		return nil, errors.New("header protection nonce shorter than 12 bytes")
	}
	return chacha20.NewUnauthenticatedCipher(cfg.hpk[:], nonce[:HeaderCipherNonceSize])
}

func (cfg *awgWireConfig) hasWireMutation() bool {
	if cfg == nil {
		return false
	}
	if cfg.s1 > 0 || cfg.s2 > 0 || cfg.s3 > 0 || cfg.s4 > 0 || cfg.randomTrailers || cfg.hasHPK {
		return true
	}
	return !cfg.h1.Equals(UintRange{Min: MessageInitiationType, Max: MessageInitiationType}) ||
		!cfg.h2.Equals(UintRange{Min: MessageResponseType, Max: MessageResponseType}) ||
		!cfg.h3.Equals(UintRange{Min: MessageCookieReplyType, Max: MessageCookieReplyType}) ||
		!cfg.h4.Equals(UintRange{Min: MessageTransportType, Max: MessageTransportType})
}

func (device *Device) HeaderProtectionCipher(nonce []byte) (*chacha20.Cipher, error) {
	return device.loadWireConfig().headerProtectionCipher(nonce)
}

func (device *Device) HasHeaderProtection() bool {
	return device.loadWireConfig().hasHPK
}
