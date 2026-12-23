package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

type namesState struct {
	mu        sync.Mutex
	dir       string
	owner     int
	resolvers func(zones []string, port int) error
	bypass    bypassList
	bypassed  []string // entries of the last complete sync
}

// NamesSupported reports whether TUN can resolve internal names on this platform.
func NamesSupported() bool { return true }

func openNames(journalPath string) (*Names, error) {
	n := &Names{namesState{
		dir: resolverDir, owner: os.Getuid(), resolvers: changeResolvers,
		bypass: bypassList{backend: networksetupBypass{}, journalPath: journalPath},
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if n.resolversServed() {
		// Another instance with its own configuration is using them.
		return n, n.bypass.sync(ctx, nil)
	}
	return n, n.remove(ctx)
}

// resolversServed reports whether something still answers on the port that
// nelan's files name, which is not so after a crash.
func (n *namesState) resolversServed() bool {
	own, err := ownResolvers(n.dir, n.owner)
	if err != nil || len(own) == 0 {
		return false
	}
	data, err := os.ReadFile(filepath.Join(n.dir, own[0]))
	if err != nil {
		return false
	}
	_, port, found := strings.Cut(strings.TrimSpace(string(data)), "\nport ")
	if !found {
		return false
	}
	conn, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", port), time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func (n *namesState) apply(ctx context.Context, zones []string, port int) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	zones = slices.Compact(slices.Sorted(slices.Values(zones)))
	if !n.resolversMatch(zones, port) {
		if err := n.resolvers(zones, port); err != nil {
			return fmt.Errorf("设置内网域名解析失败：%w", err)
		}
	}
	entries := bypassEntries(zones)
	if slices.Equal(entries, n.bypassed) && n.bypass.intact(ctx, entries) {
		return nil
	}
	n.bypassed = nil
	// Services of other software may refuse changes, which matters only when
	// their settings are the ones in use.
	if err := n.bypass.sync(ctx, entries); err != nil && !n.bypass.intact(ctx, entries) {
		return fmt.Errorf("设置代理忽略列表失败：%w", err)
	}
	n.bypassed = entries
	return nil
}

func (n *namesState) remove(ctx context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.bypassed = nil
	var failed []error
	if err := n.bypass.sync(ctx, nil); err != nil {
		failed = append(failed, fmt.Errorf("还原代理忽略列表失败：%w", err))
	}
	if !n.resolversMatch(nil, 0) {
		if err := n.resolvers(nil, 0); err != nil {
			failed = append(failed, fmt.Errorf("还原内网域名解析失败：%w", err))
		}
	}
	return errors.Join(failed...)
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
