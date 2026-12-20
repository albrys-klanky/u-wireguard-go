//go:build !linux

package device

import (
	"github.com/albrys-klanky/u-wireguard-go/conn"
	"github.com/albrys-klanky/u-wireguard-go/rwcancel"
)

func (device *Device) startRouteListener(_ conn.Bind) (*rwcancel.RWCancel, error) {
	return nil, nil
}
