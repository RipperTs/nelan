package tun

import (
	"errors"
	"net/netip"
	"os"
	"syscall"

	"github.com/mythologyli/sing-tun"
	"github.com/sagernet/sing/common/logger"

	"nelan/internal/platform"
)

// createDevice wraps the utun interface the platform layer opens, through the
// root helper unless nelan itself runs as root.
func createDevice() (tun.Tun, string, error) {
	name, fd, err := platform.OpenTUN()
	if err != nil {
		return nil, interfaceName, err
	}
	if fd == 0 {
		// sing-tun reads a zero descriptor as "create the interface".
		return nil, name, errors.Join(errors.New("无效的 TUN 描述符"), os.NewSyscallError("close", syscall.Close(fd)))
	}
	device, err := tun.New(tun.Options{
		Name:           name,
		MTU:            mtu,
		Inet4Address:   []netip.Prefix{interfacePrefix},
		FileDescriptor: fd,
		Logger:         logger.NOP(),
	})
	if err != nil {
		return nil, name, errors.Join(err, syscall.Close(fd))
	}
	return device, name, nil
}
