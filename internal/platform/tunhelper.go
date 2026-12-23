package platform

import (
	"errors"
	"net/netip"
)

// ErrTUNHelperUnavailable reports that the macOS helper cannot be reached, so
// routes can only go away together with the TUN interface.
var ErrTUNHelperUnavailable = errors.New("TUN 网络助手不可用")

// TUNMTU is the MTU of nelan's TUN interface.
const TUNMTU = 1400

// TUNPrefix is the address nelan's TUN interface holds. On macOS the
// privileged helper only changes routes on an interface carrying it and TUNMTU.
var TUNPrefix = netip.MustParsePrefix("198.18.0.1/30")
