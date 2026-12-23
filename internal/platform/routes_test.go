package platform

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// fakeRoutesBackend is an in-memory routesBackend, so tests exercise the
// journal, rollback and recovery logic without touching the machine's
// routing table. Remove is strict: deleting a route that is not present
// fails, like the real backends.
type fakeRoutesBackend struct {
	routes []Route
	// failInstall and failRemove map a prefix string to the error the
	// corresponding operation returns.
	failInstall map[string]error
	failRemove  map[string]error
	// failFirst counts operations that fail before succeeding,
	// exercising the retry path.
	failFirst int
	// onInstall runs inside Install so a test can observe state at
	// install time, such as whether the journal already exists.
	onInstall func(route Route)

	installs []Route
	removes  []Route
}

func (f *fakeRoutesBackend) Lookup(ctx context.Context, prefix netip.Prefix) ([]Route, error) {
	var matched []Route
	for _, route := range f.routes {
		if route.Prefix == prefix {
			matched = append(matched, route)
		}
	}
	return matched, nil
}

func (f *fakeRoutesBackend) Install(ctx context.Context, route Route) error {
	f.installs = append(f.installs, route)
	if f.onInstall != nil {
		f.onInstall(route)
	}
	if f.failFirst > 0 {
		f.failFirst--
		return errors.New("临时安装失败")
	}
	if err, ok := f.failInstall[route.Prefix.String()]; ok {
		return err
	}
	f.routes = append(f.routes, route)
	return nil
}

func (f *fakeRoutesBackend) Remove(ctx context.Context, route Route) error {
	f.removes = append(f.removes, route)
	if f.failFirst > 0 {
		f.failFirst--
		return errors.New("临时删除失败")
	}
	if err, ok := f.failRemove[route.Prefix.String()]; ok {
		return err
	}
	for i := range f.routes {
		if f.routes[i] == route {
			f.routes = append(f.routes[:i], f.routes[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("路由 %s 不在路由表中", route.Prefix)
}

func newFakeRoutes(t *testing.T, routes []Route) (*Routes, *fakeRoutesBackend, string) {
	t.Helper()
	journalPath := filepath.Join(t.TempDir(), "routes-journal.json")
	backend := &fakeRoutesBackend{routes: routes}
	r, err := openRoutes(journalPath, backend)
	if err != nil {
		t.Fatalf("openRoutes: %v", err)
	}
	return r, backend, journalPath
}

func testPrefixes() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
}

func routesOf(prefixes ...string) []Route {
	routes := make([]Route, len(prefixes))
	for i, p := range prefixes {
		routes[i] = Route{Prefix: netip.MustParsePrefix(p), Interface: "utun3"}
	}
	return routes
}

func TestInstallRecordsJournalBeforeWriting(t *testing.T) {
	r, backend, journalPath := newFakeRoutes(t, nil)
	var seen []routesJournal
	backend.onInstall = func(route Route) {
		j, found, err := readRoutesJournal(journalPath)
		if err != nil || !found {
			t.Errorf("安装 %s 时恢复日志缺失：%v", route.Prefix, err)
			return
		}
		seen = append(seen, j)
	}
	if err := r.Install(context.Background(), "utun3", testPrefixes()); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if len(seen) != 2 {
		t.Fatalf("两次安装时日志都应存在，实际 %d 次", len(seen))
	}
	if seen[0].Interface != "utun3" || !slices.Equal(seen[0].Written, routesOf("10.0.0.0/8")) || !slices.Equal(seen[1].Written, routesOf("10.0.0.0/8", "192.168.0.0/16")) {
		t.Errorf("日志应记录即将写入的路由，实际 %+v", seen)
	}
	if !slices.Equal(backend.routes, routesOf("10.0.0.0/8", "192.168.0.0/16")) {
		t.Errorf("安装后路由表应为计划路由，实际 %+v", backend.routes)
	}
	// The journal stays while nelan holds the routes, for crash recovery.
	if _, err := os.Stat(journalPath); err != nil {
		t.Errorf("安装后日志应保留：%v", err)
	}
}

func TestInstallRefusesForeignRoute(t *testing.T) {
	foreign := []Route{{Prefix: netip.MustParsePrefix("10.0.0.0/8"), Interface: "en0", Gateway: netip.MustParseAddr("192.168.1.1")}}
	r, backend, journalPath := newFakeRoutes(t, foreign)
	err := r.Install(context.Background(), "utun3", testPrefixes())
	if err == nil || !strings.Contains(err.Error(), "不会覆盖") {
		t.Fatalf("应返回中文不覆盖错误，实际：%v", err)
	}
	if len(backend.installs) != 0 {
		t.Errorf("拒绝后不应安装，实际 %d 次", len(backend.installs))
	}
	journalGone(t, journalPath)
	if !slices.Equal(backend.routes, foreign) {
		t.Errorf("已有路由应保留，实际 %+v", backend.routes)
	}
}

func TestInstallPreservesIdenticalExistingRoute(t *testing.T) {
	// An identical pre-existing route remains outside nelan’s ownership.
	held := routesOf("10.0.0.0/8")
	r, backend, journalPath := newFakeRoutes(t, held)
	if err := r.Install(context.Background(), "utun3", testPrefixes()); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if len(backend.installs) != 1 || backend.installs[0].Prefix != netip.MustParsePrefix("192.168.0.0/16") {
		t.Errorf("只应安装缺失的路由，实际 %+v", backend.installs)
	}
	j, found, err := readRoutesJournal(journalPath)
	if err != nil || !found {
		t.Fatalf("读取日志：%v", err)
	}
	if !slices.Equal(j.Written, routesOf("192.168.0.0/16")) {
		t.Errorf("日志应仅包含新安装的路由，实际 %+v", j.Written)
	}
	if err := r.Remove(context.Background()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if !slices.Equal(backend.routes, held) {
		t.Errorf("已有同值路由应保留，实际 %+v", backend.routes)
	}
	journalGone(t, journalPath)
}

func TestInstallRejectsInvalidInput(t *testing.T) {
	cases := []struct {
		name      string
		iface     string
		prefixes  []netip.Prefix
		wantInMsg string
	}{
		{name: "空列表", iface: "utun3", prefixes: nil, wantInMsg: "为空"},
		{name: "空接口名", iface: "", prefixes: testPrefixes(), wantInMsg: "不能为空"},
		{name: "接口名含换行", iface: "utun\n3", prefixes: testPrefixes(), wantInMsg: "非法字符"},
		{name: "接口名含斜杠", iface: "../utun3", prefixes: testPrefixes(), wantInMsg: "非法字符"},
		{name: "IPv6 前缀", iface: "utun3", prefixes: []netip.Prefix{netip.MustParsePrefix("fd00::/8")}, wantInMsg: "IPv4"},
		{name: "混合非法前缀", iface: "utun3", prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fe80::/10")}, wantInMsg: "IPv4"},
		{name: "前缀位越界", iface: "utun3", prefixes: []netip.Prefix{netip.PrefixFrom(netip.MustParseAddr("10.0.0.0"), 33)}, wantInMsg: "无效"},
	}
	for _, tc := range cases {
		r, backend, journalPath := newFakeRoutes(t, nil)
		err := r.Install(context.Background(), tc.iface, tc.prefixes)
		if err == nil || !strings.Contains(err.Error(), tc.wantInMsg) {
			t.Errorf("%s：应返回含 %q 的中文错误，实际：%v", tc.name, tc.wantInMsg, err)
		}
		if len(backend.installs) != 0 {
			t.Errorf("%s：不应安装任何路由", tc.name)
		}
		journalGone(t, journalPath)
	}
}

func TestInstallNormalizesAndDeduplicatesPrefixes(t *testing.T) {
	r, backend, _ := newFakeRoutes(t, nil)
	prefixes := []netip.Prefix{
		netip.PrefixFrom(netip.MustParseAddr("10.1.2.3"), 8), // Unmasked.
		netip.MustParsePrefix("10.0.0.0/8"),                  // Duplicate after masking.
		netip.MustParsePrefix("172.16.0.0/12"),
	}
	if err := r.Install(context.Background(), "utun3", prefixes); err != nil {
		t.Fatalf("Install: %v", err)
	}
	want := routesOf("10.0.0.0/8", "172.16.0.0/12")
	if !slices.Equal(backend.routes, want) {
		t.Errorf("路由表应为规范化去重后的结果 %+v，实际 %+v", want, backend.routes)
	}
}

func TestInstallRollsBackPartialFailure(t *testing.T) {
	r, backend, journalPath := newFakeRoutes(t, nil)
	backend.failInstall = map[string]error{"192.168.0.0/16": errors.New("route 失败")}
	err := r.Install(context.Background(), "utun3", testPrefixes())
	if err == nil || !strings.Contains(err.Error(), "192.168.0.0/16") || !strings.Contains(err.Error(), "回滚") {
		t.Fatalf("应返回含回滚说明的中文错误，实际：%v", err)
	}
	if len(backend.routes) != 0 {
		t.Errorf("失败后应完全回滚，实际 %+v", backend.routes)
	}
	journalGone(t, journalPath)
}

func TestInstallRollsBackWhenResultIsUnknown(t *testing.T) {
	r, backend, journalPath := newFakeRoutes(t, nil)
	prefixes := testPrefixes()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	backend.failInstall = map[string]error{prefixes[1].String(): context.Canceled}
	backend.onInstall = func(route Route) {
		if route.Prefix == prefixes[1] {
			// The OS applied the change before the caller lost its result.
			backend.routes = append(backend.routes, route)
			cancel()
		}
	}
	if err := r.Install(ctx, "utun3", prefixes); !errors.Is(err, context.Canceled) {
		t.Fatalf("应返回取消错误，实际：%v", err)
	}
	if len(backend.routes) != 0 {
		t.Fatalf("取消后仍存在 nelan 路由：%v", backend.routes)
	}
	journalGone(t, journalPath)
}

func TestInstallRetriesTransientFailures(t *testing.T) {
	r, backend, _ := newFakeRoutes(t, nil)
	backend.failFirst = 2 // The first route fails twice, then succeeds.
	if err := r.Install(context.Background(), "utun3", testPrefixes()); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if !slices.Equal(backend.routes, routesOf("10.0.0.0/8", "192.168.0.0/16")) {
		t.Errorf("重试后应全部安装，实际 %+v", backend.routes)
	}
}

func TestInstallRefusesWhenJournalExists(t *testing.T) {
	r, backend, journalPath := newFakeRoutes(t, nil)
	stale := routesJournal{Version: journalVersion, Interface: "utun9", Written: routesOf("10.0.0.0/8")}
	if err := writeRoutesJournal(journalPath, stale); err != nil {
		t.Fatal(err)
	}
	err := r.Install(context.Background(), "utun3", testPrefixes())
	if err == nil || !strings.Contains(err.Error(), "路由恢复日志") {
		t.Fatalf("存在旧日志时应拒绝安装，实际：%v", err)
	}
	if len(backend.installs) != 0 {
		t.Errorf("拒绝后不应安装，实际 %d 次", len(backend.installs))
	}
}

func TestInstallFailsOnCorruptJournal(t *testing.T) {
	r, backend, journalPath := newFakeRoutes(t, nil)
	content := []byte("{损坏的日志")
	if err := os.WriteFile(journalPath, content, 0o600); err != nil {
		t.Fatal(err)
	}
	err := r.Install(context.Background(), "utun3", testPrefixes())
	if err == nil || !strings.Contains(err.Error(), "损坏") {
		t.Fatalf("损坏日志应阻止 Install，实际：%v", err)
	}
	if len(backend.installs) != 0 {
		t.Errorf("不应安装，实际 %d 次", len(backend.installs))
	}
	data, _ := os.ReadFile(journalPath)
	if string(data) != string(content) {
		t.Error("损坏日志不应被覆盖")
	}
}

func TestRemoveProtectsUserModifiedRoute(t *testing.T) {
	r, backend, journalPath := newFakeRoutes(t, nil)
	if err := r.Install(context.Background(), "utun3", nil); err == nil {
		t.Fatal("空列表应被拒绝")
	}
	if err := r.Install(context.Background(), "utun3", testPrefixes()); err != nil {
		t.Fatalf("Install: %v", err)
	}
	// The user replaces one of nelan's routes mid-run.
	backend.routes[0].Gateway = netip.MustParseAddr("192.168.1.1")
	// Another route of the user exists alongside.
	backend.routes = append(backend.routes, Route{Prefix: netip.MustParsePrefix("172.16.0.0/12"), Interface: "en0"})
	if err := r.Remove(context.Background()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	modified := Route{Prefix: netip.MustParsePrefix("10.0.0.0/8"), Interface: "utun3", Gateway: netip.MustParseAddr("192.168.1.1")}
	other := Route{Prefix: netip.MustParsePrefix("172.16.0.0/12"), Interface: "en0"}
	want := []Route{modified, other}
	if !slices.Equal(backend.routes, want) {
		t.Errorf("被改写和用户的路由应保留，实际 %+v", backend.routes)
	}
	for _, removed := range backend.removes {
		if removed.Prefix == modified.Prefix || removed.Prefix == other.Prefix {
			t.Errorf("不应删除被改写或无关路由 %s", removed.Prefix)
		}
	}
	journalGone(t, journalPath)
}

func TestRemoveRetriesTransientFailures(t *testing.T) {
	r, backend, journalPath := newFakeRoutes(t, nil)
	if err := r.Install(context.Background(), "utun3", testPrefixes()); err != nil {
		t.Fatalf("Install: %v", err)
	}
	backend.failFirst = 1 // One removal fails once, then succeeds on retry.
	if err := r.Remove(context.Background()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if len(backend.routes) != 0 {
		t.Errorf("重试后应全部移除，实际 %+v", backend.routes)
	}
	journalGone(t, journalPath)
}

func TestRemoveKeepsJournalOnFailure(t *testing.T) {
	r, backend, journalPath := newFakeRoutes(t, nil)
	if err := r.Install(context.Background(), "utun3", testPrefixes()); err != nil {
		t.Fatalf("Install: %v", err)
	}
	backend.failRemove = map[string]error{"10.0.0.0/8": errors.New("route 失败")}
	err := r.Remove(context.Background())
	if err == nil || !strings.Contains(err.Error(), "日志已保留") {
		t.Fatalf("移除失败应保留日志，实际：%v", err)
	}
	if _, err := os.Stat(journalPath); err != nil {
		t.Errorf("日志应保留：%v", err)
	}
	if !slices.Equal(backend.routes, routesOf("10.0.0.0/8")) {
		t.Errorf("未失败的路由应已移除，实际 %+v", backend.routes)
	}
	// The retry record works: once the failure clears, Remove finishes.
	delete(backend.failRemove, "10.0.0.0/8")
	if err := r.Remove(context.Background()); err != nil {
		t.Fatalf("重试 Remove: %v", err)
	}
	if len(backend.routes) != 0 {
		t.Errorf("重试后应全部移除，实际 %+v", backend.routes)
	}
	journalGone(t, journalPath)
}

func TestOpenRoutesCleansAbandonedRoutes(t *testing.T) {
	// A previous run died holding the routes; its journal is still there.
	journalPath := filepath.Join(t.TempDir(), "routes-journal.json")
	written := routesOf("10.0.0.0/8", "192.168.0.0/16")
	if err := writeRoutesJournal(journalPath, routesJournal{Version: journalVersion, Interface: "utun3", Written: written}); err != nil {
		t.Fatal(err)
	}
	backend := &fakeRoutesBackend{routes: written}
	if _, err := openRoutes(journalPath, backend); err != nil {
		t.Fatalf("openRoutes: %v", err)
	}
	if len(backend.routes) != 0 {
		t.Errorf("重开应清理遗留路由，实际 %+v", backend.routes)
	}
	journalGone(t, journalPath)
}

func TestOpenRoutesKeepsJournalOnCleanupFailure(t *testing.T) {
	journalPath := filepath.Join(t.TempDir(), "routes-journal.json")
	written := routesOf("10.0.0.0/8")
	if err := writeRoutesJournal(journalPath, routesJournal{Version: journalVersion, Interface: "utun3", Written: written}); err != nil {
		t.Fatal(err)
	}
	backend := &fakeRoutesBackend{routes: written, failRemove: map[string]error{"10.0.0.0/8": errors.New("route 失败")}}
	_, err := openRoutes(journalPath, backend)
	if err == nil || !strings.Contains(err.Error(), "日志已保留") {
		t.Fatalf("清理失败应保留日志，实际：%v", err)
	}
	if _, err := os.Stat(journalPath); err != nil {
		t.Errorf("日志应保留：%v", err)
	}
}

func TestRemoveWithoutJournalIsNoOp(t *testing.T) {
	r, backend, _ := newFakeRoutes(t, nil)
	if err := r.Remove(context.Background()); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if len(backend.removes) != 0 {
		t.Errorf("无日志时不应删除，实际 %d 次", len(backend.removes))
	}
}

func TestInstallSatisfiesRouteManager(t *testing.T) {
	// *Routes must keep satisfying app.RouteManager's shape.
	var check interface {
		Install(context.Context, string, []netip.Prefix) error
		Remove(context.Context) error
	}
	r, _, _ := newFakeRoutes(t, nil)
	check = r
	_ = check
}

func TestRoutesSupported(t *testing.T) {
	switch runtime.GOOS {
	case "windows", "darwin":
		if !RoutesSupported() {
			t.Fatalf("%s 应支持系统路由", runtime.GOOS)
		}
	default:
		if RoutesSupported() {
			t.Fatalf("%s 不应支持系统路由", runtime.GOOS)
		}
		if _, err := OpenRoutes(filepath.Join(t.TempDir(), "routes-journal.json")); err == nil {
			t.Fatal("不支持的平台应返回错误")
		}
	}
}

func TestRoutesRemoveReportsMissingHelper(t *testing.T) {
	backend := &fakeRoutesBackend{failRemove: map[string]error{}}
	journal := filepath.Join(t.TempDir(), "tun-routes.json")
	routes, err := openRoutes(journal, backend)
	if err != nil {
		t.Fatal(err)
	}
	prefixes := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/25"), netip.MustParsePrefix("198.51.100.0/24")}
	if err := routes.Install(t.Context(), "utun9", prefixes); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range prefixes {
		backend.failRemove[prefix.String()] = fmt.Errorf("%w：测试", ErrTUNHelperUnavailable)
	}
	if err := routes.Remove(t.Context()); !errors.Is(err, ErrTUNHelperUnavailable) {
		t.Fatalf("应保留助手不可用的原因，实际 %v", err)
	}
	if slices.ContainsFunc(backend.removes, func(route Route) bool { return route.Prefix == prefixes[1] }) {
		t.Fatal("助手不可用时不应继续逐条重试")
	}
	// Closing the interface dropped its routes.
	backend.routes = nil
	if err := routes.Remove(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(journal); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("路由消失后应清除恢复日志")
	}
}

func TestAddKeepsForeignRoutesAndIsUndone(t *testing.T) {
	foreign := Route{Prefix: netip.MustParsePrefix("10.2.0.5/32"), Interface: "en0"}
	r, backend, journalPath := newFakeRoutes(t, []Route{foreign})
	ctx := t.Context()
	prefix := netip.MustParsePrefix
	if err := r.Install(ctx, "utun9", []netip.Prefix{prefix("10.1.0.0/24")}); err != nil {
		t.Fatal(err)
	}
	backend.failInstall = map[string]error{"10.3.0.0/24": errors.New("denied")}
	backend.onInstall = func(route Route) {
		if data, err := os.ReadFile(journalPath); err != nil || !strings.Contains(string(data), route.Prefix.String()) {
			t.Errorf("安装 %s 前必须先写日志", route.Prefix)
		}
	}
	wanted := []netip.Prefix{prefix("10.2.0.5/32"), prefix("10.3.0.0/24"), prefix("10.4.0.5/32"), prefix("10.1.0.0/24")}
	added, err := r.Add(ctx, "utun9", wanted)
	if err == nil || !strings.Contains(err.Error(), "en0") || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("应报告无法添加的路由，实际 %v", err)
	}
	if want := []netip.Prefix{prefix("10.4.0.5/32"), prefix("10.1.0.0/24")}; !slices.Equal(added, want) {
		t.Fatalf("新增 %v，预期 %v", added, want)
	}
	if _, err := r.Add(ctx, "utun8", wanted); err == nil {
		t.Fatal("日志属于其他接口时应拒绝")
	}
	if err := r.Remove(ctx); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(backend.routes, []Route{foreign}) {
		t.Fatalf("还原后剩余 %v", backend.routes)
	}
}
