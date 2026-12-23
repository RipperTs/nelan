//go:build !darwin

package platform

import (
	"context"
	"errors"
)

type namesState struct{}

// NamesSupported reports whether TUN can resolve internal names on this platform.
func NamesSupported() bool { return false }

func openNames(string) (*Names, error) {
	return nil, errors.New("当前平台不支持接管内网域名解析")
}

func (*namesState) apply(context.Context, []string, int) error { return nil }

func (*namesState) remove(context.Context) error { return nil }
