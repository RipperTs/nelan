package platform

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

type namesState struct {
	mu        sync.Mutex
	dir       string
	owner     int
	resolvers func(zones []string, port int) error
}

// NamesSupported reports whether TUN can resolve internal names on this platform.
func NamesSupported() bool { return true }

func openNames(string) (*Names, error) {
	n := &Names{namesState{dir: resolverDir, owner: os.Getuid(), resolvers: changeResolvers}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return n, n.remove(ctx)
}

func (n *namesState) apply(ctx context.Context, zones []string, port int) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	zones = slices.Compact(slices.Sorted(slices.Values(zones)))
	if n.resolversMatch(zones, port) {
		return nil
	}
	if err := n.resolvers(zones, port); err != nil {
		return fmt.Errorf("设置内网域名解析失败：%w", err)
	}
	return nil
}

func (n *namesState) remove(context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.resolversMatch(nil, 0) {
		return nil
	}
	if err := n.resolvers(nil, 0); err != nil {
		return fmt.Errorf("还原内网域名解析失败：%w", err)
	}
	return nil
}

// resolversMatch reports whether nelan's files are exactly those for zones. The
// files are readable by everyone, so this needs no helper.
func (n *namesState) resolversMatch(zones []string, port int) bool {
	own, err := ownResolvers(n.dir, n.owner)
	if err != nil {
		return false
	}
	slices.Sort(own)
	if !slices.Equal(own, zones) {
		return false
	}
	for _, zone := range zones {
		data, err := os.ReadFile(filepath.Join(n.dir, zone))
		if err != nil || string(data) != resolverContent(n.owner, port) {
			return false
		}
	}
	return true
}
