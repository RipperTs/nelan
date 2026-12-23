package tun

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"nelan/internal/platform"
)

// TestInstalledHelper runs the real thing through the helper nelan installed:
// it sends TCP through the interface and checks everything is undone.
func TestInstalledHelper(t *testing.T) {
	if os.Getenv("NELAN_TEST_TUN") != "1" {
		t.Skip("设置 NELAN_TEST_TUN=1 以运行，需要先在 nelan 中启用过 TUN 模式")
	}
	// Installing from here would install the test executable instead of nelan.
	if err := platform.ConnectTUNHelper(); err != nil {
		t.Fatalf("请先在 nelan 中启用一次 TUN 模式：%v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	// TEST-NET-3 never carries real traffic.
	prefix := netip.MustParsePrefix("203.0.113.0/24")
	routes, err := platform.OpenRoutes(filepath.Join(t.TempDir(), "tun-routes.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, removeFirst := range []bool{true, false} {
		tunnel, err := Start(ctx, []netip.Prefix{prefix}, func(_ context.Context, _, address string) (net.Conn, error) {
			client, server := net.Pipe()
			go func() {
				defer server.Close()
				_, _ = io.WriteString(server, address)
			}()
			return client, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		defer tunnel.Close()
		if err := routes.Install(ctx, tunnel.InterfaceName(), []netip.Prefix{prefix}); err != nil {
			t.Fatal(err)
		}
		conn, err := net.DialTimeout("tcp", "203.0.113.7:80", 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		got, err := io.ReadAll(conn)
		conn.Close()
		if err != nil || string(got) != "203.0.113.7:80" {
			t.Fatalf("经 TUN 收到 %q, %v", got, err)
		}
		wide := filepath.Join(t.TempDir(), "wide.json")
		if wideRoutes, err := platform.OpenRoutes(wide); err != nil {
			t.Fatal(err)
		} else if err := wideRoutes.Install(ctx, tunnel.InterfaceName(), []netip.Prefix{netip.MustParsePrefix("240.0.0.0/5")}); err == nil {
			t.Fatal("助手应拒绝过大的网段")
		}
		if removeFirst {
			if err := routes.Remove(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if err := tunnel.Close(); err != nil {
			t.Fatal(err)
		}
		// Routes left in place disappear with the interface.
		if err := routes.Remove(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := net.InterfaceByName(tunnel.InterfaceName()); err == nil {
			t.Fatalf("关闭后网卡 %s 仍存在", tunnel.InterfaceName())
		}
	}
}
