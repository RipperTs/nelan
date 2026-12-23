package platform

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

type fakeBypass struct {
	enabled  map[string]bool
	lists    map[string][]string
	writes   int
	writeErr error
	refuses  string // a service that cannot be changed
	onWrite  func()
	location string
}

func bypassEntries(zones []string) []string {
	var entries []string
	for _, zone := range zones {
		entries = append(entries, zone, "*."+zone)
	}
	return entries
}

func newFakeBypass() *fakeBypass {
	return &fakeBypass{
		enabled: map[string]bool{"Wi-Fi": true, "Ethernet": true, "Old": false},
		lists:   map[string][]string{"Wi-Fi": {"*.local", "10.0.0.0/8"}, "Ethernet": nil, "Old": {"localhost"}},
	}
}

func (f *fakeBypass) Location(context.Context) (string, error) {
	return cmp.Or(f.location, "Automatic"), nil
}

func (f *fakeBypass) Services(context.Context) (map[string]bool, error) {
	return maps.Clone(f.enabled), nil
}

func (f *fakeBypass) Read(_ context.Context, service string) ([]string, error) {
	return slices.Clone(f.lists[service]), nil
}

func (f *fakeBypass) Write(_ context.Context, service string, entries []string) error {
	if f.writeErr != nil {
		return f.writeErr
	}
	if service == f.refuses {
		return errors.New("refused")
	}
	if f.onWrite != nil {
		f.onWrite()
	}
	f.writes++
	f.lists[service] = slices.Clone(entries)
	return nil
}

func (f *fakeBypass) Effective(context.Context) ([]string, bool, error) {
	return f.lists["Wi-Fi"], true, nil
}

func assertLists(t *testing.T, f *fakeBypass, want map[string][]string) {
	t.Helper()
	for service, entries := range want {
		if !slices.Equal(f.lists[service], entries) {
			t.Fatalf("%s = %v，预期 %v", service, f.lists[service], entries)
		}
	}
}

func TestBypassListRestoresOnlyItsEntries(t *testing.T) {
	backend := newFakeBypass()
	journal := filepath.Join(t.TempDir(), "names.json")
	backend.onWrite = func() {
		if _, err := os.Stat(journal); err != nil && len(backend.lists["Ethernet"]) == 0 {
			t.Fatal("必须先写恢复日志再修改系统设置")
		}
	}
	list := &bypassList{backend: backend, journalPath: journal}
	ctx := t.Context()
	// The user already had this one, so it must stay.
	backend.lists["Wi-Fi"] = append(backend.lists["Wi-Fi"], "Example.com")
	if err := list.sync(ctx, bypassEntries([]string{"example.com"})); err != nil {
		t.Fatal(err)
	}
	assertLists(t, backend, map[string][]string{
		"Wi-Fi": {"*.local", "10.0.0.0/8", "Example.com", "*.example.com"}, "Ethernet": {"example.com", "*.example.com"}, "Old": {"localhost"},
	})
	writes := backend.writes
	if err := list.sync(ctx, bypassEntries([]string{"example.com"})); err != nil || backend.writes != writes {
		t.Fatalf("没有变化时不应写入：%v", err)
	}

	// Other software replaced the list; nelan adds its entries again.
	backend.lists["Wi-Fi"] = []string{"localhost", "example.com"}
	if list.intact(ctx, bypassEntries([]string{"example.com"})) {
		t.Fatal("应发现条目被清掉")
	}
	if err := list.sync(ctx, bypassEntries([]string{"example.com"})); err != nil {
		t.Fatal(err)
	}
	assertLists(t, backend, map[string][]string{"Wi-Fi": {"localhost", "example.com", "*.example.com"}})
	// The user adds an entry while nelan runs.
	backend.lists["Wi-Fi"] = append(backend.lists["Wi-Fi"], "192.0.2.1")

	// A new controller reads the journal, as after a crash.
	restarted := &bypassList{backend: backend, journalPath: journal}
	if err := restarted.sync(ctx, nil); err != nil {
		t.Fatal(err)
	}
	assertLists(t, backend, map[string][]string{
		"Wi-Fi": {"localhost", "example.com", "192.0.2.1"}, "Ethernet": nil, "Old": {"localhost"},
	})
	if _, err := os.Stat(journal); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("还原后应删除日志：%v", err)
	}
}

func TestBypassListChangesZones(t *testing.T) {
	backend := newFakeBypass()
	list := &bypassList{backend: backend, journalPath: filepath.Join(t.TempDir(), "names.json")}
	ctx := t.Context()
	for _, zone := range []string{"example.com", "example.org"} {
		if err := list.sync(ctx, bypassEntries([]string{zone})); err != nil {
			t.Fatal(err)
		}
	}
	assertLists(t, backend, map[string][]string{"Wi-Fi": {"*.local", "10.0.0.0/8", "example.org", "*.example.org"}})
	// Services that were disabled or removed meanwhile must not block restoring.
	backend.enabled["Wi-Fi"] = false
	delete(backend.enabled, "Ethernet")
	if err := list.sync(ctx, nil); err != nil {
		t.Fatal(err)
	}
	assertLists(t, backend, map[string][]string{"Wi-Fi": {"*.local", "10.0.0.0/8"}})
}

func TestBypassListRetriesRestore(t *testing.T) {
	backend := newFakeBypass()
	list := &bypassList{backend: backend, journalPath: filepath.Join(t.TempDir(), "names.json")}
	ctx := t.Context()
	if err := list.sync(ctx, []string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	backend.writeErr = errors.New("busy")
	if err := list.sync(ctx, nil); !errors.Is(err, backend.writeErr) {
		t.Fatalf("应报告失败，实际 %v", err)
	}
	backend.writeErr = nil
	if err := list.sync(ctx, nil); err != nil {
		t.Fatal(err)
	}
	assertLists(t, backend, map[string][]string{"Wi-Fi": {"*.local", "10.0.0.0/8"}, "Ethernet": nil})
}

func TestBypassListKeepsInvalidJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "names.json")
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	backend := newFakeBypass()
	if err := (&bypassList{backend: backend, journalPath: path}).sync(t.Context(), []string{"example.com"}); err == nil || backend.writes != 0 {
		t.Fatalf("日志无效时不应改动系统设置：%v", err)
	}
}

func TestParseProxyOutput(t *testing.T) {
	if got := parseBypassEntries("There aren't any bypass domains set on Wi-Fi.\n"); len(got) != 0 {
		t.Fatalf("空列表解析为 %v", got)
	}
	if got := parseBypassEntries("::1\n*.local\n<local>\n"); !slices.Equal(got, []string{"::1", "*.local", "<local>"}) {
		t.Fatalf("列表解析为 %v", got)
	}
	entries, proxied := parseEffectiveProxy("<dictionary> {\n  ExceptionsList : <array> {\n    0 : ::1\n    1 : *.local\n  }\n  HTTPEnable : 1\n  HTTPPort : 7890\n}\n")
	if !proxied || !slices.Equal(entries, []string{"::1", "*.local"}) {
		t.Fatalf("解析为 %v, %v", entries, proxied)
	}
	if _, proxied := parseEffectiveProxy("<dictionary> {\n  HTTPEnable : 0\n  FTPPassive : 1\n}\n"); proxied {
		t.Fatal("未启用代理时不应报告代理")
	}
}

// TestNetworksetupBypassReads only reads the settings of this Mac.
func TestNetworksetupBypassReads(t *testing.T) {
	backend := networksetupBypass{}
	services, err := backend.Services(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for name := range services {
		if _, err := backend.Read(t.Context(), name); err != nil {
			t.Fatal(err)
		}
	}
	if location, err := backend.Location(t.Context()); err != nil || location == "" {
		t.Fatalf("当前位置 %q, %v", location, err)
	}
	if _, _, err := backend.Effective(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestNamesIgnoresServicesNotInUse(t *testing.T) {
	for refuses, wantErr := range map[string]bool{"Ethernet": false, "Wi-Fi": true} {
		backend := newFakeBypass()
		backend.refuses = refuses
		names := &Names{namesState{
			dir: t.TempDir(), owner: 501, resolvers: func([]string, int) error { return nil },
			bypass: bypassList{backend: backend, journalPath: filepath.Join(t.TempDir(), "names.json")},
		}}
		if err := names.Apply(t.Context(), NameSettings{Zones: []string{"example.com"}, Bypass: bypassEntries([]string{"example.com"}), Port: 5300}); (err != nil) != wantErr {
			t.Errorf("%s 拒绝写入时返回 %v", refuses, err)
		}
		if err := names.Remove(t.Context()); err != nil {
			t.Errorf("%s 拒绝写入后无法还原：%v", refuses, err)
		}
		assertLists(t, backend, map[string][]string{"Wi-Fi": {"*.local", "10.0.0.0/8"}, "Ethernet": nil})
	}
}

func TestBypassListRestoresEachLocation(t *testing.T) {
	backend := newFakeBypass()
	list := &bypassList{backend: backend, journalPath: filepath.Join(t.TempDir(), "names.json")}
	ctx := t.Context()
	wanted := []string{"example.com"}
	backend.location = "Office"
	if err := list.sync(ctx, wanted); err != nil {
		t.Fatal(err)
	}
	office := backend.lists
	// The other location has a service of the same name with its own list.
	backend.location, backend.lists = "Home", map[string][]string{"Wi-Fi": {"localhost"}}
	if err := list.sync(ctx, wanted); err != nil {
		t.Fatal(err)
	}
	if err := list.sync(ctx, nil); err != nil {
		t.Fatal(err)
	}
	assertLists(t, backend, map[string][]string{"Wi-Fi": {"localhost"}, "Ethernet": nil})
	writes := backend.writes
	if err := list.sync(ctx, nil); err != nil || backend.writes != writes {
		t.Fatalf("其他位置的条目不应影响当前位置：%v", err)
	}
	backend.location, backend.lists = "Office", office
	if err := list.sync(ctx, nil); err != nil {
		t.Fatal(err)
	}
	assertLists(t, backend, map[string][]string{"Wi-Fi": {"*.local", "10.0.0.0/8"}, "Ethernet": nil})
	if _, err := os.Stat(list.journalPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("全部还原后应删除日志：%v", err)
	}
}
