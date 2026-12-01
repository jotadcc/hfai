package correlate

import (
	"strings"
	"testing"

	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/inventory"
	"github.com/jotadcc/hfai/internal/system"
)

// All versions and package evidence below are synthetic.
func TestDebianKernelProvenance(t *testing.T) {
	unsigned := DebianKernelEvidence{UnameRelease: "6.1.0-28-amd64", ProcVersion: "Linux version 6.1.0-28-amd64 (builder) Debian 6.1.124-1 (synthetic)", Arch: "amd64", BootImageAttested: true, Image: DebianKernelImage{BinaryPackage: "linux-image-6.1.0-28-amd64-unsigned", SourcePackage: "linux", SourceVersion: "6.1.124-1", OwnsVmlinuz: true}}
	signed := unsigned
	signed.Image = DebianKernelImage{BinaryPackage: "linux-image-6.1.0-28-amd64", SourcePackage: "linux-signed-amd64", SourceVersion: "6.1.124-1+b1", OwnsVmlinuz: true, Signed: true, MappedLinuxSource: "linux", MappedLinuxVersion: "6.1.124-1"}
	cases := []struct {
		name            string
		ev              DebianKernelEvidence
		proven          bool
		version, reason string
	}{
		{"unsigned", unsigned, true, "6.1.124-1", ""}, {"signed", signed, true, "6.1.124-1", ""},
	}
	add := func(name string, base DebianKernelEvidence, edit func(*DebianKernelEvidence), reason string) {
		edit(&base)
		cases = append(cases, struct {
			name            string
			ev              DebianKernelEvidence
			proven          bool
			version, reason string
		}{name, base, false, "", reason})
	}
	add("custom matching release without attestation", unsigned, func(e *DebianKernelEvidence) { e.BootImageAttested = false }, "attest")
	add("not package owned", unsigned, func(e *DebianKernelEvidence) { e.Image.OwnsVmlinuz = false }, "owning")
	add("missing image", unsigned, func(e *DebianKernelEvidence) { e.Image.BinaryPackage = "" }, "no installed")
	add("unparsable proc", unsigned, func(e *DebianKernelEvidence) { e.ProcVersion = "invalid" }, "could not be parsed")
	add("missing mapping", signed, func(e *DebianKernelEvidence) { e.Image.MappedLinuxVersion = "" }, "underlying")
	add("ambiguous mapping", signed, func(e *DebianKernelEvidence) { e.Image.MappedLinuxSource = "linux,other" }, "underlying")
	add("inconsistent source", signed, func(e *DebianKernelEvidence) { e.Image.SourcePackage = "linux-signed-arm64" }, "signed image source")
	add("wrapper version mismatch", signed, func(e *DebianKernelEvidence) { e.Image.SourceVersion = "6.1.125-1" }, "does not map")
	add("replaced image without evidence", unsigned, func(e *DebianKernelEvidence) { e.BootImageAttested = false; e.Image.SourceVersion = "6.1.125-1" }, "attest")
	// The current evidence model cannot represent boot-time source mapping separately
	// from the replaced installed image, so this remains unproved despite attestation.
	add("replaced image with attestation but no historical mapping", unsigned, func(e *DebianKernelEvidence) { e.Image.SourceVersion = "6.1.125-1" }, "replaced after boot")
	bin := signed
	bin.ProcVersion = "Linux version 6.1.0-28-amd64 (builder) Debian 6.1.124-1+b2 (synthetic)"
	bin.Image.MappedLinuxVersion = "6.1.124-1+b2"
	cases = append(cases, struct {
		name            string
		ev              DebianKernelEvidence
		proven          bool
		version, reason string
	}{"running binNMU retained", bin, true, "6.1.124-1+b2", ""})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src, ver, ok, reason := debianKernelProvenance(tc.ev)
			if ok != tc.proven || ver != tc.version || (ok && (src != "linux" || reason != "")) || (!ok && (src != "" || !strings.Contains(reason, tc.reason))) {
				t.Fatalf("got %q %q %v %q", src, ver, ok, reason)
			}
		})
	}
}

// The running binNMU version is passed intact to Debian version comparison.
func TestDebianKernelBinNMUComparison(t *testing.T) {
	ev := DebianKernelEvidence{UnameRelease: "6.1.0-28-amd64", ProcVersion: "Linux version 6.1.0-28-amd64 (builder) Debian 6.1.124-1+b2 (synthetic)", Arch: "amd64", BootImageAttested: true, Image: DebianKernelImage{BinaryPackage: "linux-image-6.1.0-28-amd64", SourcePackage: "linux-signed-amd64", SourceVersion: "6.1.124-1+b1", OwnsVmlinuz: true, Signed: true, MappedLinuxSource: "linux", MappedLinuxVersion: "6.1.124-1+b2"}}
	_, version, proven, reason := debianKernelProvenance(ev)
	if !proven {
		t.Fatal(reason)
	}
	cmp, err := compareVersions(version, "6.1.124-1")
	if err != nil || cmp <= 0 {
		t.Fatalf("compare running version %q: %d, %v", version, cmp, err)
	}
}

func TestStripBinNMU(t *testing.T) {
	for _, tc := range []struct{ in, want string }{{"1.2-3+b12", "1.2-3"}, {"1.2-3", "1.2-3"}, {"1.2-3+b", "1.2-3+b"}, {"1.2-3+b1x", "1.2-3+b1x"}, {"1+b2+deb1", "1+b2+deb1"}} {
		t.Run(tc.in, func(t *testing.T) {
			if got := stripBinNMU(tc.in); got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}

func TestDebianKernelFindingsUnproved(t *testing.T) {
	inv := inventory.Inventory{Arch: "amd64", Kernel: system.KernelInfo{Running: "6.1.0-28-amd64"}, Packages: []dpkg.ResolvedPackage{{BinaryPackage: "linux-image-6.1.0-28-amd64", SourcePackage: "linux", SourceVersion: "6.1.124-1"}, {BinaryPackage: "linux-image-6.1.0-29-amd64", SourcePackage: "linux", SourceVersion: "6.1.125-1"}}}
	findings, images := debianKernelFindings(inv)
	if len(findings) != 1 || findings[0].Exposure != Unknown || findings[0].SourcePackage != "linux" || findings[0].ExposureDetail == "" {
		t.Fatalf("findings: %+v", findings)
	}
	if len(images) != 2 {
		t.Fatalf("images: %+v", images)
	}
}
