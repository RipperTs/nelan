package platform

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"nelan/internal/routing"
)

// macOS sends queries for a domain to the server that /etc/resolver/<domain>
// names, see resolver(5). Only root can write there, so the helper does.
const resolverDir = "/etc/resolver"

// resolverMark starts every file nelan writes, which tells it apart from files
// of others and of nelan's other users.
func resolverMark(owner int) string {
	return fmt.Sprintf("# Managed by nelan for user %d, removed when TUN stops.\n", owner)
}

func resolverContent(owner, port int) string {
	return fmt.Sprintf("%snameserver 127.0.0.1\nport %d\n", resolverMark(owner), port)
}

func validateResolvers(zones []string, port int) error {
	if len(zones) == 0 {
		return nil
	}
	if port < 1024 || port > 65535 {
		return errors.New("DNS 端口无效")
	}
	if len(zones) > MaxNameZones {
		return fmt.Errorf("内网域名超过 %d 个", MaxNameZones)
	}
	for _, zone := range zones {
		// Also keeps path separators and whole public suffixes out.
		if zone == "" || routing.InternalZone(zone) != zone {
			return fmt.Errorf("内网域名 %q 无效", zone)
		}
	}
	return nil
}

// ownResolvers returns the zones in dir that nelan wrote for owner.
func ownResolvers(dir string, owner int) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var zones []string
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err == nil && strings.HasPrefix(string(data), resolverMark(owner)) {
			zones = append(zones, entry.Name())
		}
	}
	return zones, nil
}

// replaceResolvers makes zones the only ones nelan has in dir for owner. Files
// of others are never touched; one for a wanted zone is an error, after which
// nothing of nelan is left.
func replaceResolvers(dir string, owner int, zones []string, port int) error {
	if err := validateResolvers(zones, port); err != nil {
		return err
	}
	if err := removeResolvers(dir, owner); err != nil || len(zones) == 0 {
		return err
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	for _, zone := range zones {
		if err := writeResolver(filepath.Join(dir, zone), resolverContent(owner, port)); err != nil {
			if errors.Is(err, os.ErrExist) {
				err = fmt.Errorf("%s 已有其他软件的解析配置，nelan 不会覆盖", filepath.Join(dir, zone))
			}
			return errors.Join(err, removeResolvers(dir, owner))
		}
	}
	return nil
}

func writeResolver(path, content string) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	_, err = file.WriteString(content)
	if err := errors.Join(err, file.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func removeResolvers(dir string, owner int) error {
	zones, err := ownResolvers(dir, owner)
	if err != nil {
		return err
	}
	var failed []error
	for _, zone := range zones {
		if err := os.Remove(filepath.Join(dir, zone)); err != nil && !errors.Is(err, os.ErrNotExist) {
			failed = append(failed, err)
		}
	}
	return errors.Join(failed...)
}

// setSystemResolvers needs root.
func setSystemResolvers(owner int, zones []string, port int) error {
	if err := replaceResolvers(resolverDir, owner, zones, port); err != nil {
		return err
	}
	// Forget answers from before the change, above all "no such name".
	_ = exec.Command("/usr/bin/dscacheutil", "-flushcache").Run()
	_ = exec.Command("/usr/bin/killall", "-HUP", "mDNSResponder").Run()
	return nil
}
