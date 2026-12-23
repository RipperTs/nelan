package assets

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"testing"

	"github.com/egoist/mygo/ui"
)

func TestIconPNGs(t *testing.T) {
	appIcon, err := os.ReadFile(filepath.Join("..", "..", "resources", "icon.png"))
	if err != nil {
		t.Fatalf("read resources/icon.png: %v", err)
	}
	cases := []struct {
		name string
		data []byte
		w, h int
	}{
		{"resources/icon.png", appIcon, 1024, 1024},
		{"LogoPNG", LogoPNG, 128, 128},
		{"WindowIconPNG", WindowIconPNG, 64, 64},
		{"TrayIconPNG", TrayIconPNG, 32, 32},
		{"TrayTemplatePNG", TrayTemplatePNG, 36, 36},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.data) == 0 {
				t.Fatalf("%s is empty", tc.name)
			}
			img, err := png.Decode(bytes.NewReader(tc.data))
			if err != nil {
				t.Fatalf("%s decode failed: %v", tc.name, err)
			}
			b := img.Bounds()
			if b.Dx() != tc.w || b.Dy() != tc.h {
				t.Fatalf("%s dimensions = %dx%d, want %dx%d", tc.name, b.Dx(), b.Dy(), tc.w, tc.h)
			}
			for _, pt := range [][2]int{
				{b.Min.X, b.Min.Y},
				{b.Max.X - 1, b.Min.Y},
				{b.Min.X, b.Max.Y - 1},
				{b.Max.X - 1, b.Max.Y - 1},
			} {
				if _, _, _, a := img.At(pt[0], pt[1]).RGBA(); a != 0 {
					t.Fatalf("%s corner (%d,%d) alpha = %d, want transparent (0)", tc.name, pt[0], pt[1], a)
				}
			}
			cx, cy := b.Min.X+b.Dx()/2, b.Min.Y+b.Dy()/2
			if _, _, _, a := img.At(cx, cy).RGBA(); a != 0xffff {
				t.Fatalf("%s center (%d,%d) alpha = %d, want opaque (65535)", tc.name, cx, cy, a)
			}
		})
	}
}

// TestTrayTemplateIsMonochrome keeps color out of the menu bar icon: macOS
// tints a template image from its alpha alone.
func TestTrayTemplateIsMonochrome(t *testing.T) {
	img, err := png.Decode(bytes.NewReader(TrayTemplatePNG))
	if err != nil {
		t.Fatal(err)
	}
	b := img.Bounds()
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			if r, g, bl, _ := img.At(x, y).RGBA(); r|g|bl != 0 {
				t.Fatalf("pixel (%d,%d) is not black", x, y)
			}
		}
	}
}

// TestMacOSIconHasStandardMargin checks that the .icns body fills 824 of 1024
// pixels, as other macOS icons do; a full-bleed one looks oversized in the Dock.
func TestMacOSIconHasStandardMargin(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "packaging", "macos", "AppIcon.icns"))
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(icnsEntry(t, data, "ic10")))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := img.Bounds(), image.Rect(0, 0, 1024, 1024); got != want {
		t.Fatalf("bounds = %v, want %v", got, want)
	}
	var body image.Rectangle
	for y := range 1024 {
		for x := range 1024 {
			if _, _, _, a := img.At(x, y).RGBA(); a > 0x7fff {
				body = body.Union(image.Rect(x, y, x+1, y+1))
			}
		}
	}
	if want := image.Rect(100, 100, 924, 924); body != want {
		t.Fatalf("icon body = %v, want %v", body, want)
	}
}

func icnsEntry(t *testing.T, data []byte, kind string) []byte {
	t.Helper()
	if len(data) < 8 || string(data[:4]) != "icns" {
		t.Fatal("not an .icns file")
	}
	for rest := data[8:]; len(rest) >= 8; {
		n := int(binary.BigEndian.Uint32(rest[4:8]))
		if n < 8 || n > len(rest) {
			t.Fatalf("invalid .icns entry length %d", n)
		}
		if string(rest[:4]) == kind {
			return rest[8:n]
		}
		rest = rest[n:]
	}
	t.Fatalf(".icns has no %s entry", kind)
	return nil
}

func TestEmbeddedSVGs(t *testing.T) {
	ink := color.NRGBA{R: 15, G: 23, B: 42, A: 255}
	cases := []struct {
		name string
		svg  string
		w, h float32
	}{
		{"WordmarkSVG", WordmarkSVG, 168, 56},
		{"WordmarkZhSVG", WordmarkZhSVG, 100, 56},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ui.ParseSVG([]byte(tc.svg))
			if err != nil {
				t.Fatalf("ParseSVG(%s) failed: %v", tc.name, err)
			}
			if w, h := parsed.Size(); w != tc.w || h != tc.h {
				t.Fatalf("%s size = %vx%v, want %vx%v", tc.name, w, h, tc.w, tc.h)
			}
			if unsupported := parsed.Unsupported(); len(unsupported) > 0 {
				t.Fatalf("%s has unsupported SVG features: %v", tc.name, unsupported)
			}
			if img := parsed.Image(int(tc.w), int(tc.h), ink); !hasOpaqueColor(img, ink) {
				t.Fatalf("%s rendered no opaque pixels in currentColor", tc.name)
			}
		})
	}
}

func hasOpaqueColor(img interface {
	Bounds() image.Rectangle
	RGBAAt(x, y int) color.RGBA
}, want color.NRGBA) bool {
	b := img.Bounds()
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			c := img.RGBAAt(x, y)
			if c.A == 255 && c.R == want.R && c.G == want.G && c.B == want.B {
				return true
			}
		}
	}
	return false
}
