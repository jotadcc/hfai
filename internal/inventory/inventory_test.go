package inventory

import (
	"context"
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/system"
	"testing"
)

func TestCollect(t *testing.T) {
	// Package and kernel data are synthetic.
	inv, err := Collect(context.Background(), Dependencies{System: system.Dependencies{GOARCH: "amd64", ReadFile: func(path string) ([]byte, error) {
		if path == "/etc/os-release" {
			return []byte("ID=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n"), nil
		}
		return []byte("1.2-3-generic\n"), nil
	}}, Runner: dpkg.Runner(func(context.Context, string, ...string) ([]byte, error) {
		return []byte("linux|1.2-3|linux-image-1.2-3-generic|1.2-3|amd64|install ok installed\n"), nil
	})})
	if err != nil || len(inv.Packages) != 1 || inv.Kernel.ResolvedSourcePackage != "linux" {
		t.Fatalf("%+v %v", inv, err)
	}
}
