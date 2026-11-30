package correlate

import (
	"testing"

	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
)

// TestWantedAdvisoryKeys checks the set mirrors every lookup Correlate performs
// on FeedSet.Advisories: installed source and binary packages, plus the kernel
// source aliases (unsigned/signed/meta) of each installed kernel image and the
// running kernel's variant.
func TestWantedAdvisoryKeys(t *testing.T) {
	inv := inventory.Inventory{
		Arch: "arm64",
		Kernel: system.KernelInfo{
			Running:               "6.8.0-151-generic-64k",
			ResolvedSourcePackage: "linux-signed",
			ResolvedSourceVersion: "6.8.0-151.151",
		},
		Packages: []dpkg.ResolvedPackage{
			{BinaryPackage: "openssl", BinaryVersion: "3.0.2-0ubuntu1", SourcePackage: "openssl", SourceVersion: "3.0.2-0ubuntu1"},
			{BinaryPackage: "libssl3", BinaryVersion: "3.0.2-0ubuntu1", SourcePackage: "openssl", SourceVersion: "3.0.2-0ubuntu1"},
			{BinaryPackage: "linux-image-6.8.0-151-generic-64k", BinaryVersion: "6.8.0-151.151", SourcePackage: "linux-signed", SourceVersion: "6.8.0-151.151"},
		},
	}

	keys := WantedAdvisoryKeys(inv)

	// Installed source and binary packages.
	for _, want := range []string{"openssl", "libssl3", "linux-signed", "linux-image-6.8.0-151-generic-64k"} {
		if !keys[want] {
			t.Errorf("expected installed key %q to be wanted", want)
		}
	}
	// Kernel aliases for the running signed kernel (variant "linux").
	for _, want := range []string{"linux", "linux-signed", "linux-meta"} {
		if !keys[want] {
			t.Errorf("expected kernel alias %q to be wanted", want)
		}
	}
	// A package neither installed nor a kernel alias must be absent, so a loader
	// using this set drops its advisories.
	if keys["bash"] || keys["curl"] {
		t.Errorf("non-installed package was wrongly wanted: %v", keys)
	}
}

// TestWantedAdvisoryKeysHWEVariant checks a hwe kernel contributes its
// hwe-suffixed aliases, not just the bare linux ones.
func TestWantedAdvisoryKeysHWEVariant(t *testing.T) {
	inv := inventory.Inventory{
		Arch: "amd64",
		Kernel: system.KernelInfo{
			Running:               "6.8.0-45-generic",
			ResolvedSourcePackage: "linux-signed-hwe-6.8",
			ResolvedSourceVersion: "6.8.0-45.45~22.04.1",
		},
		Packages: []dpkg.ResolvedPackage{
			{BinaryPackage: "linux-image-6.8.0-45-generic", BinaryVersion: "6.8.0-45.45~22.04.1", SourcePackage: "linux-signed-hwe-6.8", SourceVersion: "6.8.0-45.45~22.04.1"},
		},
	}
	keys := WantedAdvisoryKeys(inv)
	for _, want := range []string{"linux-hwe-6.8", "linux-signed-hwe-6.8", "linux-meta-hwe-6.8"} {
		if !keys[want] {
			t.Errorf("expected hwe kernel alias %q to be wanted: %v", want, keys)
		}
	}
}
