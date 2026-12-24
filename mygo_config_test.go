package main

import (
	"encoding/json"
	"os"
	"testing"
)

func TestMyGoConfigMacOSIcon(t *testing.T) {
	raw, err := os.ReadFile("mygo.json")
	if err != nil {
		t.Fatalf("read mygo.json: %v", err)
	}
	var cfg struct {
		MacOS struct {
			Icon string `json:"icon"`
		} `json:"macos"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("unmarshal mygo.json: %v", err)
	}
	// Without macos.icon the bundle falls back to the full-bleed resources/icon.png.
	if cfg.MacOS.Icon != "packaging/macos/AppIcon.icns" {
		t.Fatalf("mygo.json macos.icon = %q, want packaging/macos/AppIcon.icns", cfg.MacOS.Icon)
	}
}
