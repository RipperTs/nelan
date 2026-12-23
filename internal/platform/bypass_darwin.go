package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
)

// A system proxy of other software resolves names itself and would never ask
// nelan. The proxy settings keep a list of hosts that programs connect to
// directly, to which nelan adds the internal zones while TUN runs.

type bypassBackend interface {
	// Services returns every network service and whether it is enabled.
	// Location names the current network location.
	Location(ctx context.Context) (string, error)
	Services(ctx context.Context) (map[string]bool, error)
	Read(ctx context.Context, service string) ([]string, error)
	Write(ctx context.Context, service string, entries []string) error
	// Effective returns the entries in use and whether any proxy is.
	Effective(ctx context.Context) (entries []string, proxied bool, err error)
}

// bypassList adds entries to the lists of all enabled services. The journal
// records them before they are written, so exactly those are removed later,
// and never one that was there before.
type bypassList struct {
	backend     bypassBackend
	journalPath string
}

// bypassJournalVersion 2 tells network locations apart.
const bypassJournalVersion = 2

// bypassJournal records the entries nelan added, by network location and
// service. macOS keeps separate settings per location, often for services of
// the same name, and networksetup only reaches those of the current one.
type bypassJournal struct {
	Version   int                            `json:"version"`
	Locations map[string]map[string][]string `json:"locations"`
}

func containsEntry(entries []string, entry string) bool {
	return slices.ContainsFunc(entries, func(other string) bool { return strings.EqualFold(entry, other) })
}

// intact reports whether the settings in use need no repair. It is much
// cheaper than sync, which looks at every service.
func (b *bypassList) intact(ctx context.Context, wanted []string) bool {
	entries, proxied, err := b.backend.Effective(ctx)
	if err != nil {
		return false
	}
	return !proxied || !slices.ContainsFunc(wanted, func(entry string) bool { return !containsEntry(entries, entry) })
}

// sync makes wanted the entries nelan has in the lists of the current network
// location. Entries of others keep their place. What nelan added in another
// location stays in the journal until sync runs while that one is current.
func (b *bypassList) sync(ctx context.Context, wanted []string) error {
	journal, err := b.readJournal()
	if err != nil {
		return err
	}
	if len(wanted) == 0 && len(journal.Locations) == 0 {
		return nil
	}
	location, err := b.backend.Location(ctx)
	if err != nil {
		return err
	}
	if len(wanted) == 0 && len(journal.Locations[location]) == 0 {
		return nil
	}
	services, err := b.backend.Services(ctx)
	if err != nil {
		return err
	}
	if journal.Locations[location] == nil {
		journal.Locations[location] = make(map[string][]string)
	}
	added := journal.Locations[location]
	for name := range added {
		if _, exists := services[name]; !exists {
			delete(added, name)
		}
	}
	var failed []error
	for _, name := range slices.Sorted(maps.Keys(services)) {
		if !services[name] && len(added[name]) == 0 {
			continue
		}
		if err := b.syncService(ctx, journal, added, name, wanted); err != nil {
			failed = append(failed, fmt.Errorf("网络服务 %q：%w", name, err))
		}
	}
	return errors.Join(append(failed, b.writeJournal(journal))...)
}

// syncService updates added, which is the part of journal for the location.
func (b *bypassList) syncService(ctx context.Context, journal bypassJournal, added map[string][]string, name string, wanted []string) error {
	current, err := b.backend.Read(ctx, name)
	if err != nil {
		return err
	}
	ours := added[name]
	next := slices.DeleteFunc(slices.Clone(current), func(entry string) bool {
		return containsEntry(ours, entry) && !containsEntry(wanted, entry)
	})
	var missing []string
	for _, entry := range wanted {
		if !containsEntry(next, entry) {
			missing = append(missing, entry)
		}
	}
	next = append(next, missing...)
	if !slices.Equal(next, current) {
		if len(missing) > 0 {
			for _, entry := range missing {
				if !containsEntry(ours, entry) {
					ours = append(ours, entry)
				}
			}
			added[name] = ours
			if err := b.writeJournal(journal); err != nil {
				return err
			}
		}
		if err := retryWrite(ctx, func(ctx context.Context) error {
			return b.backend.Write(ctx, name, next)
		}); err != nil {
			return err
		}
	}
	ours = slices.DeleteFunc(slices.Clone(ours), func(entry string) bool { return !containsEntry(wanted, entry) })
	if len(ours) == 0 {
		delete(added, name)
	} else {
		added[name] = ours
	}
	return nil
}

func (b *bypassList) readJournal() (bypassJournal, error) {
	journal := bypassJournal{Version: bypassJournalVersion}
	data, err := os.ReadFile(b.journalPath)
	if err == nil {
		if err = json.Unmarshal(data, &journal); err == nil && journal.Version != bypassJournalVersion {
			err = errors.New("版本不受支持")
		}
		if err != nil {
			return journal, fmt.Errorf("代理忽略列表恢复日志 %s 无效：%w", b.journalPath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return journal, fmt.Errorf("读取代理忽略列表恢复日志失败：%w", err)
	}
	if journal.Locations == nil {
		journal.Locations = make(map[string]map[string][]string)
	}
	return journal, nil
}

// writeJournal removes the file when nothing is left to restore.
func (b *bypassList) writeJournal(journal bypassJournal) error {
	maps.DeleteFunc(journal.Locations, func(_ string, added map[string][]string) bool { return len(added) == 0 })
	var err error
	if len(journal.Locations) == 0 {
		if err = os.Remove(b.journalPath); errors.Is(err, os.ErrNotExist) {
			err = nil
		}
	} else {
		var data []byte
		if data, err = json.MarshalIndent(journal, "", "  "); err == nil {
			err = writeAtomicFile(b.journalPath, data)
		}
	}
	if err != nil {
		return fmt.Errorf("记录代理忽略列表恢复日志失败：%w", err)
	}
	return nil
}

type networksetupBypass struct{}

func (networksetupBypass) Location(ctx context.Context) (string, error) {
	out, err := runNetworkSetup(ctx, "-getcurrentlocation")
	if err != nil {
		return "", fmt.Errorf("读取当前网络位置失败：%w", err)
	}
	location := strings.TrimSpace(out)
	if location == "" {
		return "", errors.New("无法识别当前网络位置")
	}
	return location, nil
}

func (networksetupBypass) Services(ctx context.Context) (map[string]bool, error) {
	out, err := runNetworkSetup(ctx, "-listallnetworkservices")
	if err != nil {
		return nil, fmt.Errorf("列出网络服务失败：%w", err)
	}
	services := make(map[string]bool)
	for i, line := range strings.Split(out, "\n") {
		// The first line explains that "*" marks disabled services.
		if line = strings.TrimSpace(line); i == 0 || line == "" {
			continue
		}
		name, disabled := strings.CutPrefix(line, "*")
		services[name] = !disabled
	}
	return services, nil
}

func (networksetupBypass) Read(ctx context.Context, service string) ([]string, error) {
	out, err := runNetworkSetup(ctx, "-getproxybypassdomains", service)
	if err != nil {
		return nil, fmt.Errorf("读取代理忽略列表失败：%w", err)
	}
	return parseBypassEntries(out), nil
}

func parseBypassEntries(out string) []string {
	var entries []string
	for line := range strings.Lines(out) {
		// An empty list is reported with a sentence.
		if line = strings.TrimSpace(line); line != "" && !strings.Contains(line, " ") {
			entries = append(entries, line)
		}
	}
	return entries
}

func (networksetupBypass) Write(ctx context.Context, service string, entries []string) error {
	if len(entries) == 0 {
		entries = []string{"Empty"}
	}
	if _, err := runNetworkSetup(ctx, append([]string{"-setproxybypassdomains", service}, entries...)...); err != nil {
		return fmt.Errorf("写入代理忽略列表失败：%w", err)
	}
	return nil
}

func (networksetupBypass) Effective(ctx context.Context) ([]string, bool, error) {
	out, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return nil, false, err
	}
	entries, proxied := parseEffectiveProxy(string(out))
	return entries, proxied, nil
}

func parseEffectiveProxy(out string) (entries []string, proxied bool) {
	inList := false
	for line := range strings.Lines(out) {
		key, value, found := strings.Cut(strings.TrimSpace(line), " : ")
		switch {
		case key == "ExceptionsList":
			inList = true
		case strings.TrimSpace(line) == "}":
			inList = false
		case found && inList:
			entries = append(entries, value)
		case found && value == "1" && slices.Contains([]string{"HTTPEnable", "HTTPSEnable", "SOCKSEnable"}, key):
			proxied = true
		}
	}
	return entries, proxied
}
