package platform

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func readZone(t *testing.T, dir, zone string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, zone))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return string(data)
}

func TestReplaceResolvers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "resolver")
	if err := replaceResolvers(dir, 501, nil, 0); err != nil {
		t.Fatalf("目录不存在时清理应成功：%v", err)
	}
	if err := replaceResolvers(dir, 501, []string{"example.com", "example.org"}, 5300); err != nil {
		t.Fatal(err)
	}
	if got := readZone(t, dir, "example.com"); got != resolverMark(501)+"nameserver 127.0.0.1\nport 5300\n" {
		t.Fatalf("内容不正确：%q", got)
	}
	// Another user's file and one of other software must survive everything.
	foreign := map[string]string{"example.net": resolverContent(502, 5301), "corp.example.net": "nameserver 192.0.2.1\n"}
	for zone, content := range foreign {
		if err := os.WriteFile(filepath.Join(dir, zone), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := replaceResolvers(dir, 501, []string{"example.org"}, 5302); err != nil {
		t.Fatal(err)
	}
	if own, err := ownResolvers(dir, 501); err != nil || !slices.Equal(own, []string{"example.org"}) {
		t.Fatalf("应只保留新的域名：%v, %v", own, err)
	}
	if err := replaceResolvers(dir, 501, []string{"example.com", "example.net"}, 5302); err == nil {
		t.Fatal("不应覆盖已有的解析配置")
	}
	if own, err := ownResolvers(dir, 501); err != nil || len(own) != 0 {
		t.Fatalf("失败后不应留下文件：%v, %v", own, err)
	}
	for zone, content := range foreign {
		if got := readZone(t, dir, zone); got != content {
			t.Fatalf("%s 被改动：%q", zone, got)
		}
	}
}

func TestValidateResolvers(t *testing.T) {
	many := make([]string, MaxNameZones+1)
	for i := range many {
		many[i] = "example.com"
	}
	for _, test := range []struct {
		zones []string
		port  int
	}{
		{[]string{"../passwd"}, 5300},
		{[]string{"com"}, 5300},
		{[]string{"com.cn"}, 5300},
		{[]string{"oa.example.com"}, 5300},
		{[]string{"Example.com"}, 5300},
		{[]string{""}, 5300},
		{[]string{"example.com"}, 53},
		{[]string{"example.com"}, 70000},
		{many, 5300},
	} {
		if err := validateResolvers(test.zones, test.port); err == nil {
			t.Errorf("应拒绝 %d 个域名 %q，端口 %d", len(test.zones), test.zones[0], test.port)
		}
	}
	if err := validateResolvers([]string{"example.com", "example.com.cn"}, 5300); err != nil {
		t.Fatal(err)
	}
}

func TestTUNHelperDropsNamesWithConnection(t *testing.T) {
	dir := t.TempDir()
	ops := helperOps{names: func(zones []string, port int) error { return replaceResolvers(dir, 501, zones, port) }}
	client, done := startFakeHelper(t, ops)
	if _, _, err := client.call(helperRequest{Op: helperNames, Zones: []string{"evil/../x"}, Port: 5300}); err == nil {
		t.Fatal("助手应拒绝无效域名")
	}
	if _, _, err := client.call(helperRequest{Op: helperNames, Zones: []string{"example.com"}, Port: 5300}); err != nil {
		t.Fatal(err)
	}
	if readZone(t, dir, "example.com") == "" {
		t.Fatal("未写入解析配置")
	}
	client.conn.Close() // As when the app crashes.
	<-done
	if got := readZone(t, dir, "example.com"); got != "" {
		t.Fatalf("应用退出后仍留有解析配置：%q", got)
	}
}

func TestNamesRepairAndRemove(t *testing.T) {
	dir := t.TempDir()
	calls := 0
	names := &Names{namesState{dir: dir, owner: 501, resolvers: func(zones []string, port int) error {
		calls++
		return replaceResolvers(dir, 501, zones, port)
	}, bypass: bypassList{backend: newFakeBypass(), journalPath: filepath.Join(t.TempDir(), "names.json")}}}
	ctx := t.Context()
	apply := func(want int) {
		t.Helper()
		if err := names.Apply(ctx, NameSettings{Zones: []string{"example.org", "example.com"}, Port: 5300}); err != nil {
			t.Fatal(err)
		}
		if calls != want {
			t.Fatalf("助手被调用 %d 次，预期 %d", calls, want)
		}
	}
	apply(1)
	apply(1) // Nothing to do, so the helper is not asked.
	if err := os.Remove(filepath.Join(dir, "example.com")); err != nil {
		t.Fatal(err)
	}
	apply(2)
	if readZone(t, dir, "example.com") == "" {
		t.Fatal("未修复被删除的配置")
	}
	for range 2 {
		if err := names.Remove(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if own, _ := ownResolvers(dir, 501); len(own) != 0 || calls != 3 {
		t.Fatalf("还原后剩余 %v，助手被调用 %d 次", own, calls)
	}
}

func TestResolversServed(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dir := t.TempDir()
	if resolversServed(dir, 501) {
		t.Fatal("没有解析配置时不应视为正在使用")
	}
	if err := replaceResolvers(dir, 501, []string{"example.com"}, listener.Addr().(*net.TCPAddr).Port); err != nil {
		t.Fatal(err)
	}
	if !resolversServed(dir, 501) {
		t.Fatal("端口有服务时应视为正在使用")
	}
	listener.Close()
	if resolversServed(dir, 501) {
		t.Fatal("端口无服务时应视为残留")
	}
}

func TestNamesLeavesOneConflictingZone(t *testing.T) {
	dir := t.TempDir()
	foreign := "nameserver 192.0.2.1\n"
	if err := os.WriteFile(filepath.Join(dir, "example.org"), []byte(foreign), 0644); err != nil {
		t.Fatal(err)
	}
	calls := 0
	backend := newFakeBypass()
	names := &Names{namesState{dir: dir, owner: 501, resolvers: func(zones []string, port int) error {
		calls++
		return replaceResolvers(dir, 501, zones, port)
	}, bypass: bypassList{backend: backend, journalPath: filepath.Join(t.TempDir(), "names.json")}}}
	settings := NameSettings{
		Zones: []string{"example.com", "example.org"}, Port: 5300,
		Bypass: []string{"example.com", "*.example.com", "oa.example.org", "*.oa.example.org"},
	}
	for range 2 {
		var conflict *ZoneConflictError
		if err := names.Apply(t.Context(), settings); !errors.As(err, &conflict) || !slices.Equal(conflict.Zones, []string{"example.org"}) {
			t.Fatalf("应只报告冲突的域名，实际 %v", err)
		}
	}
	if calls != 1 {
		t.Fatalf("冲突不应导致反复改写，助手被调用 %d 次", calls)
	}
	if readZone(t, dir, "example.com") != resolverContent(501, 5300) || readZone(t, dir, "example.org") != foreign {
		t.Fatal("应接管其余域名并保留其他软件的配置")
	}
	assertLists(t, backend, map[string][]string{"Ethernet": {"example.com", "*.example.com"}})
}
