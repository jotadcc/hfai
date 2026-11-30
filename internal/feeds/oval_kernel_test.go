package feeds

import (
	"os"
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/correlate"
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
)

func TestOVALKernelRealDefinition(t *testing.T) {
	f, err := os.Open("../../testdata/feeds/oval/noble-cve-oval-trimmed.xml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := parseOVAL(f, "noble")
	if err != nil {
		t.Fatal(err)
	}
	id := "oval:com.ubuntu.noble:def:2020123510000000"
	d := m.Definitions[id]
	m.Definitions = map[string]*correlate.OVALDefinition{id: d, "oval:com.ubuntu.noble:def:100": m.Definitions["oval:com.ubuntu.noble:def:100"]}
	// SYNTHETIC running releases exercise the real definition's boundaries.
	for _, tc := range []struct {
		running, truth string
		exposure       correlate.ExposureState
	}{
		{"6.8.0-34-generic", "true", correlate.VulnerableFixAvailable},
		{"6.8.0-35-generic", "false", ""}, {"6.8.0-36-generic", "false", ""},
		{"6.8.0-34-other", "false", ""}, {"", "unknown", correlate.Unknown}, {"malformed", "unknown", correlate.Unknown},
	} {
		t.Run(tc.running, func(t *testing.T) {
			// The host's installed running kernel is 6.8.0-34 (its image and
			// RunningBinaryPackage are fixed); tc.running is a SYNTHETIC uname that
			// only probes the OVAL definition's ABI boundary.
			inv := inventory.Inventory{Release: system.OSRelease{VersionCodename: "noble"}}
			inv.Kernel.Running = tc.running
			inv.Kernel.RunningBinaryPackage = "linux-image-6.8.0-34-generic"
			inv.Kernel.ResolvedSourcePackage = "linux"
			inv.Kernel.ResolvedSourceVersion = "6.8.0-34.34"
			inv.Packages = []dpkg.ResolvedPackage{{BinaryPackage: "linux-image-6.8.0-34-generic", SourcePackage: "linux", SourceVersion: "6.8.0-34.34", BinaryVersion: "6.8.0-34.34"}}
			if got := m.OVALDefinitionTruth(id, inv); got != tc.truth {
				t.Fatalf("truth %s, want %s", got, tc.truth)
			}
			r := correlate.Correlate(inv, correlate.FeedSet{OVALModel: m, OSV: correlate.SourceStatus{Available: true}, OVAL: correlate.SourceStatus{Available: true}})
			if tc.exposure == "" {
				if len(r.Findings) != 0 {
					t.Fatalf("unexpected findings: %+v", r.Findings)
				}
				return
			}
			if len(r.Findings) != 1 || r.Findings[0].Exposure != tc.exposure || r.Findings[0].FixedVersion != "" {
				t.Fatalf("findings: %+v", r.Findings)
			}
		})
	}
}

// TestOVALKernelFixABIRealDefinition checks that the fixing ABI from the real
// definition's variable_state ("0:6.8.0-35") reaches the finding as a
// structured field and the remediation detail, never FixedVersion, and drives
// RebootRequired from the newest installed kernel image.
func TestOVALKernelFixABIRealDefinition(t *testing.T) {
	f, err := os.Open("../../testdata/feeds/oval/noble-cve-oval-trimmed.xml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := parseOVAL(f, "noble")
	if err != nil {
		t.Fatal(err)
	}
	id := "oval:com.ubuntu.noble:def:2020123510000000"
	m.Definitions = map[string]*correlate.OVALDefinition{id: m.Definitions[id], "oval:com.ubuntu.noble:def:100": m.Definitions["oval:com.ubuntu.noble:def:100"]}

	// SYNTHETIC inventories: a host running the affected 6.8.0-34 ABI with
	// different additional kernel images installed.
	image := func(rel, ver string) dpkg.ResolvedPackage {
		return dpkg.ResolvedPackage{BinaryPackage: "linux-image-" + rel, BinaryVersion: ver, SourcePackage: "linux", SourceVersion: ver}
	}
	for _, tc := range []struct {
		name   string
		extra  []dpkg.ResolvedPackage
		reboot *bool
	}{
		{"fixed kernel installed, not running", []dpkg.ResolvedPackage{image("6.8.0-35-generic", "6.8.0-35.35")}, boolPtr(true)},
		{"no newer kernel installed", nil, boolPtr(false)},
		{"newer image of another flavor only", []dpkg.ResolvedPackage{image("6.8.0-35-lowlatency", "6.8.0-35.35")}, boolPtr(false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inv := inventory.Inventory{Release: system.OSRelease{VersionCodename: "noble"}, Arch: "amd64"}
			inv.Kernel.Running = "6.8.0-34-generic"
			inv.Kernel.RunningBinaryPackage = "linux-image-6.8.0-34-generic"
			inv.Kernel.ResolvedSourcePackage = "linux"
			inv.Kernel.ResolvedSourceVersion = "6.8.0-34.34"
			inv.Packages = append([]dpkg.ResolvedPackage{image("6.8.0-34-generic", "6.8.0-34.34")}, tc.extra...)
			r := correlate.Correlate(inv, correlate.FeedSet{OVALModel: m, OSV: correlate.SourceStatus{Available: true}, OVAL: correlate.SourceStatus{Available: true}})
			if len(r.Findings) != 1 {
				t.Fatalf("findings: %+v", r.Findings)
			}
			got := r.Findings[0]
			if got.Exposure != correlate.VulnerableFixAvailable || got.FixedVersion != "" || got.FixedKernelABI != "0:6.8.0-35" {
				t.Fatalf("exposure %s, fixed version %q, fix ABI %q", got.Exposure, got.FixedVersion, got.FixedKernelABI)
			}
			if !strings.Contains(got.Remediation.Detail, "kernel fix in ABI 0:6.8.0-35 or later") {
				t.Errorf("remediation detail %q does not name the fix ABI", got.Remediation.Detail)
			}
			if (got.RebootRequired == nil) != (tc.reboot == nil) || (got.RebootRequired != nil && *got.RebootRequired != *tc.reboot) {
				t.Errorf("RebootRequired = %v, want %v", deref(got.RebootRequired), deref(tc.reboot))
			}
		})
	}
}

func boolPtr(b bool) *bool { return &b }

func deref(b *bool) any {
	if b == nil {
		return nil
	}
	return *b
}

func TestOVALKernelMachineClassRealDefinition(t *testing.T) {
	f, err := os.Open("../../testdata/feeds/oval/noble-cve-2024-41079.xml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := parseOVAL(f, "noble")
	if err != nil {
		t.Fatal(err)
	}
	// SYNTHETIC inventory exercises the captured riscv uname criterion alone.
	m.Definitions["synthetic-uname"] = &correlate.OVALDefinition{Class: "vulnerability", CVEs: []string{"CVE-2024-41079"}, Criteria: &correlate.OVALNode{Kind: "criterion", TestRef: "oval:com.ubuntu.noble:tst:201245420000460"}}
	inv := inventory.Inventory{}
	inv.Kernel.Running = "6.8.0-147-generic"
	if got := m.OVALDefinitionTruth("synthetic-uname", inv); got != "unknown" {
		t.Fatalf("empty architecture: got %s, want unknown", got)
	}
	delete(m.Definitions, "synthetic-uname")
	// SYNTHETIC running releases and architectures exercise the captured definition.
	for _, tc := range []struct {
		name, running, arch string
		exposure            correlate.ExposureState
	}{
		{"amd64 affected", "6.8.0-47-generic", "amd64", correlate.VulnerableFixAvailable},
		{"amd64 fixed", "6.8.0-147-generic", "amd64", ""},
		{"riscv", "6.8.0-47-generic", "riscv64", correlate.VulnerableFixAvailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inv := inventory.Inventory{Release: system.OSRelease{VersionCodename: "noble"}, Arch: tc.arch}
			inv.Kernel.Running = tc.running
			inv.Kernel.RunningBinaryPackage = "linux-image-6.8.0-147-generic"
			inv.Kernel.ResolvedSourcePackage = "linux"
			inv.Kernel.ResolvedSourceVersion = "6.8.0-147.147"
			inv.Packages = []dpkg.ResolvedPackage{{BinaryPackage: inv.Kernel.RunningBinaryPackage, SourcePackage: "linux", SourceVersion: "6.8.0-147.147", BinaryVersion: "6.8.0-147.147"}}
			r := correlate.Correlate(inv, correlate.FeedSet{OVALModel: m, OSV: correlate.SourceStatus{Available: true}, OVAL: correlate.SourceStatus{Available: true}})
			if tc.exposure == "" {
				if len(r.Findings) != 0 {
					t.Fatalf("unexpected findings: %+v", r.Findings)
				}
				return
			}
			if len(r.Findings) != 1 || r.Findings[0].Exposure != tc.exposure {
				t.Fatalf("findings: %+v, want %s", r.Findings, tc.exposure)
			}
		})
	}
}

func TestOVALUnameFields(t *testing.T) {
	// SYNTHETIC values exercise supported and unsupported uname conditions.
	for _, tc := range []struct{ name, fields, arch, want string }{
		{"riscv", `<machine_class>riscv64</machine_class><os_release operation="pattern match">6\.8</os_release>`, "riscv64", "true"},
		{"amd64", `<machine_class>riscv64</machine_class><os_release operation="pattern match">6\.8</os_release>`, "amd64", "false"},
		{"empty architecture", `<machine_class>riscv64</machine_class>`, "", "unknown"},
		{"arm pattern", `<machine_class operation="pattern match">^aarch64$</machine_class>`, "arm64", "true"},
		{"unknown field", `<processor_type>x</processor_type>`, "amd64", "unknown"},
		{"unknown operation", `<machine_class operation="not equal">riscv64</machine_class>`, "amd64", "unknown"},
		{"release equals", `<os_release operation="equals">6.8.0-47-generic</os_release>`, "amd64", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := `<oval_definitions><definition id="d" class="vulnerability"><criteria><criterion test_ref="t"/></criteria></definition><uname_test id="t"><object object_ref="o"/><state state_ref="s"/></uname_test><uname_object id="o"/><uname_state id="s">` + tc.fields + `</uname_state></oval_definitions>`
			m, err := parseOVAL(strings.NewReader(doc), "noble")
			if err != nil {
				t.Fatal(err)
			}
			inv := inventory.Inventory{Arch: tc.arch}
			inv.Kernel.Running = "6.8.0-47-generic"
			if got := m.OVALDefinitionTruth("d", inv); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}
