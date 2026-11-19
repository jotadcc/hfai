package feeds

import (
	"os"
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/correlate"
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
			inv := inventory.Inventory{Release: system.OSRelease{VersionCodename: "noble"}}
			inv.Kernel.Running = tc.running
			inv.Kernel.ResolvedSourcePackage = "linux"
			inv.Kernel.ResolvedSourceVersion = "6.8.0-34.34"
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
			inv.Kernel.ResolvedSourcePackage = "linux"
			inv.Kernel.ResolvedSourceVersion = "6.8.0-147.147"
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
