/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"errors"
	"fmt"
	"math"
	randv2 "math/rand/v2"
	"strconv"
	"strings"
	"sync/atomic"
)

// UintRange represents an inclusive range [Min, Max].
// A zero range {0, 0} represents a disabled/default setting.
type UintRange struct {
	Min uint32
	Max uint32
}

func ParseUintRange(s string, maxBound uint64) (UintRange, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "(off)" {
		return UintRange{}, nil
	}
	left, right, hasDash := strings.Cut(s, "-")
	if !hasDash {
		v, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return UintRange{}, fmt.Errorf("invalid range value %q: %w", s, err)
		}
		if v > math.MaxUint32 || v > maxBound {
			return UintRange{}, fmt.Errorf("value %d exceeds maximum %d", v, maxBound)
		}
		return UintRange{Min: uint32(v), Max: uint32(v)}, nil
	}
	if left == "" || right == "" {
		return UintRange{}, fmt.Errorf("invalid range %q", s)
	}
	minVal, err := strconv.ParseUint(left, 10, 32)
	if err != nil {
		return UintRange{}, fmt.Errorf("invalid range start %q: %w", left, err)
	}
	maxVal, err := strconv.ParseUint(right, 10, 32)
	if err != nil {
		return UintRange{}, fmt.Errorf("invalid range end %q: %w", right, err)
	}
	if maxVal > maxBound {
		return UintRange{}, fmt.Errorf("range end %d exceeds maximum %d", maxVal, maxBound)
	}
	if minVal > maxVal {
		return UintRange{}, fmt.Errorf("invalid range %q: min (%d) > max (%d)", s, minVal, maxVal)
	}
	if minVal > math.MaxUint32 || maxVal > math.MaxUint32 {
		return UintRange{}, fmt.Errorf("range value exceeds uint32 maximum")
	}
	return UintRange{Min: uint32(minVal), Max: uint32(maxVal)}, nil
}

func (r *UintRange) FromString(s string) error {
	parsed, err := ParseUintRange(s, math.MaxUint32)
	if err != nil {
		return err
	}
	*r = parsed
	return nil
}

func (r *UintRange) FromString16(s string) error {
	parsed, err := ParseUintRange(s, math.MaxUint16)
	if err != nil {
		return err
	}
	*r = parsed
	return nil
}

func (r UintRange) String() string {
	if r.IsZero() {
		return "0"
	}
	if r.Min == r.Max {
		return strconv.FormatUint(uint64(r.Min), 10)
	}
	return fmt.Sprintf("%d-%d", r.Min, r.Max)
}

func (r UintRange) IsZero() bool {
	return r.Min == 0 && r.Max == 0
}

func (r UintRange) Equals(other UintRange) bool {
	return r.Min == other.Min && r.Max == other.Max
}

func (r UintRange) Contains(v uint32) bool {
	return v >= r.Min && v <= r.Max
}

func (r UintRange) Overlap(other UintRange) bool {
	return r.Min <= other.Max && other.Min <= r.Max
}

func (r UintRange) PickOne() uint32 {
	if r.Min >= r.Max {
		return r.Min
	}
	span := uint64(r.Max) - uint64(r.Min) + 1
	return r.Min + uint32(randv2.Uint64N(span))
}

type atomicUintRange struct {
	v atomic.Uint64
}

func packUintRange(r UintRange) uint64 {
	return (uint64(r.Min) << 32) | uint64(r.Max)
}

func unpackUintRange(v uint64) UintRange {
	return UintRange{
		Min: uint32(v >> 32),
		Max: uint32(v),
	}
}

func (a *atomicUintRange) Load() UintRange {
	return unpackUintRange(a.v.Load())
}

func (a *atomicUintRange) Store(r UintRange) {
	a.v.Store(packUintRange(r))
}

func (a *atomicUintRange) Swap(r UintRange) UintRange {
	return unpackUintRange(a.v.Swap(packUintRange(r)))
}

var errHeaderRangeZero = errors.New("header range must not contain 0")

func validateHeaderRange(r UintRange) error {
	if r.Min == 0 {
		return errHeaderRangeZero
	}
	return nil
}
