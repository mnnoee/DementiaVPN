//go:build !linux

package device

import (
	"dementia/conn"
	"dementia/rwcancel"
)

func (device *Device) startRouteListener(_ conn.Bind) (*rwcancel.RWCancel, error) {
	return nil, nil
}
