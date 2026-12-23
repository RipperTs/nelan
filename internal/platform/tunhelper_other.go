//go:build !darwin

package platform

import "context"

// RunTUNHelper reports whether args asked for the macOS TUN helper.
func RunTUNHelper([]string) (bool, error) { return false, nil }

// AuthorizeTUN is a no-op where TUN needs an elevated process instead of a helper.
func AuthorizeTUN(context.Context) error { return nil }

// TUNHelperInstalled is always false outside macOS.
func TUNHelperInstalled() bool { return false }

// UninstallTUNHelper is a no-op outside macOS.
func UninstallTUNHelper(context.Context) error { return nil }
