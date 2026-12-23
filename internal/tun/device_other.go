//go:build !darwin

package tun

import (
	"net/netip"

	"github.com/mythologyli/sing-tun"
	"github.com/sagernet/sing/common/logger"
)

func createDevice() (tun.Tun, string, error) {
	name := tun.CalculateInterfaceName(interfaceName)
	device, err := tun.New(tun.Options{
		Name:         name,
		MTU:          mtu,
		Inet4Address: []netip.Prefix{interfacePrefix},
		AutoRoute:    false,
		Logger:       logger.NOP(),
	})
	return device, name, err
}
