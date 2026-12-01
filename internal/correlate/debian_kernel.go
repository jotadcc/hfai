package correlate

import (
	"fmt"
	"strings"

	"github.com/jotadcc/hfai/internal/inventory"
)

// Debian running-kernel handling (design §7). A kernel CVE is only real
// against the image that actually boots, and a name/version match alone does
// not prove provenance: a custom kernel can reuse the release string and a
// package-owned image can be replaced before or after boot. HFAI must
// establish, from trustworthy boot-time measurement or attestation, that the
// running image is the exact package-owned image bytes, and verify those bytes
// against authenticated Debian package metadata. If that evidence is
// unavailable or cannot be verified, provenance is unproved and the kernel is
// a single UNKNOWN finding — never NOT_EXPOSED.
//
// The inventory HFAI currently collects carries no such attestation, so a real
// Debian scan always takes the fail-closed UNKNOWN path. The provenance
// decision itself is a pure, verifiable function (debianKernelProvenance) so
// the §7 cases — custom kernel with a matching release string, an unprovable
// signed-wrapper mapping, a replaced image with and without sufficient
// evidence, signed and unsigned images, binNMU suffixes, a missing image
// package — are covered by fixture tests. Wiring real boot-time evidence into
// the inventory is a follow-up (see docs/design/multi-distro.md §7).

// DebianKernelEvidence is the structured input the §7 provenance check needs.
// It is deliberately explicit about the boot-time binding because that is what
// separates "the installed package matches the running release string" (never
// enough) from "the running image is provably the package-owned image bytes".
type DebianKernelEvidence struct {
	// UnameRelease is uname -r, e.g. "6.1.0-28-amd64".
	UnameRelease string
	// ProcVersion is the raw /proc/version line, which carries the running
	// release and the Debian source version (e.g. "... Debian 6.1.124-1 ...").
	ProcVersion string
	// Arch is the host architecture ("amd64"/"arm64"), used to name the signed
	// source package (linux-signed-<arch>).
	Arch string
	// BootImageAttested is true only when a trustworthy boot-time measurement
	// or attestation binds the running image to the exact package-owned image
	// bytes, verified against authenticated Debian package metadata. HFAI has
	// no such source wired today, so it is false in practice: §7 then makes the
	// running kernel UNKNOWN rather than trust a reused release string.
	BootImageAttested bool
	// Image is the installed kernel-image package evidence from dpkg.
	Image DebianKernelImage
}

// DebianKernelImage is the installed image package and the dpkg evidence that
// maps it to a kernel source (unsigned), or a signed wrapper to its underlying
// linux source (signed).
type DebianKernelImage struct {
	// BinaryPackage is the installed image package, e.g.
	// "linux-image-6.1.0-28-amd64" or "linux-image-6.1.0-28-amd64-unsigned".
	BinaryPackage string
	// SourcePackage/SourceVersion are the dpkg Source field and source version
	// of BinaryPackage.
	SourcePackage string
	SourceVersion string
	// OwnsVmlinuz is true when dpkg records this package as owning
	// /boot/vmlinuz-<release> or the corresponding modules directory. Without
	// it the image bytes are not package-owned and provenance is unproved.
	OwnsVmlinuz bool
	// Signed marks a signed wrapper (source linux-signed-<arch>); its mapping to
	// the underlying linux source must be established from the fields below.
	Signed bool
	// MappedLinuxSource/MappedLinuxVersion are the linux source package and
	// version a signed wrapper's dpkg Depends and source fields identify. For a
	// signed image the wrapper's own source version must equal MappedLinuxVersion
	// after stripping a binNMU suffix (+bN) — see provenance below.
	MappedLinuxSource  string
	MappedLinuxVersion string
}

// debianKernelProvenance decides, per §7, whether the running Debian kernel can
// be resolved to a scorable (source package, source version). proven is false
// whenever any required evidence is missing, ambiguous or inconsistent, with a
// short reason; the caller then emits a single UNKNOWN finding. The returned
// version is the parsed running source version (unsigned) or the mapped linux
// source version (signed), never with a binNMU suffix stripped — the +bN strip
// is used only for the wrapper/linux equality check.
func debianKernelProvenance(ev DebianKernelEvidence) (src, ver string, proven bool, reason string) {
	rel, procVer, ok := parseProcVersion(ev.ProcVersion)
	if !ok {
		return "", "", false, "/proc/version could not be parsed for the running release and Debian source version"
	}
	if ev.UnameRelease == "" || rel != ev.UnameRelease {
		return "", "", false, fmt.Sprintf("/proc/version release %q does not match uname %q", rel, ev.UnameRelease)
	}
	if validateDebianVersion(procVer) != nil {
		return "", "", false, fmt.Sprintf("running Debian source version %q is not a valid Debian version", procVer)
	}
	// A matching release string alone is never proof: the image may be a custom
	// build or have been replaced. Require boot-time attestation binding the
	// running bytes to the package-owned image.
	if !ev.BootImageAttested {
		return "", "", false, "running image provenance could not be attested to the installed package bytes"
	}
	img := ev.Image
	if img.BinaryPackage == "" {
		return "", "", false, "no installed kernel-image package for the running release"
	}
	if imgRel, ok := imageBinaryRelease(img.BinaryPackage); !ok || imgRel != ev.UnameRelease {
		return "", "", false, fmt.Sprintf("installed image %q does not match the running release %q", img.BinaryPackage, ev.UnameRelease)
	}
	if !img.OwnsVmlinuz {
		return "", "", false, "dpkg does not record the image package as owning the running kernel image or modules"
	}
	if img.Signed {
		return debianSignedProvenance(ev, procVer)
	}
	// Unsigned image: its dpkg source must be the kernel source "linux".
	if img.SourcePackage != "linux" {
		return "", "", false, fmt.Sprintf("unsigned image source %q is not the Debian \"linux\" source", img.SourcePackage)
	}
	// Scored version is the running source version from /proc/version (the
	// installed source version must agree with it; a disagreement means the
	// on-disk image is not the running one).
	if img.SourceVersion != "" && img.SourceVersion != procVer {
		return "", "", false, fmt.Sprintf("installed image source version %q differs from the running %q (image replaced after boot?)", img.SourceVersion, procVer)
	}
	return "linux", procVer, true, ""
}

// debianSignedProvenance resolves a signed wrapper to its underlying linux
// source. The wrapper's dpkg source must be linux-signed-<arch>, and its source
// version must equal the mapped linux version after stripping a binNMU suffix
// (+bN); a bare name or version match is not proof of the mapping.
func debianSignedProvenance(ev DebianKernelEvidence, procVer string) (string, string, bool, string) {
	img := ev.Image
	wantSigned := "linux-signed-" + ev.Arch
	if ev.Arch == "" || img.SourcePackage != wantSigned {
		return "", "", false, fmt.Sprintf("signed image source %q is not %q", img.SourcePackage, wantSigned)
	}
	if img.MappedLinuxSource != "linux" || img.MappedLinuxVersion == "" {
		return "", "", false, "signed wrapper does not identify the underlying \"linux\" source and version"
	}
	if validateDebianVersion(img.MappedLinuxVersion) != nil {
		return "", "", false, fmt.Sprintf("mapped linux version %q is not a valid Debian version", img.MappedLinuxVersion)
	}
	// The wrapper/linux equality tolerates only a binNMU suffix on the wrapper.
	if stripBinNMU(img.SourceVersion) != stripBinNMU(img.MappedLinuxVersion) {
		return "", "", false, fmt.Sprintf("signed wrapper version %q does not map to linux version %q", img.SourceVersion, img.MappedLinuxVersion)
	}
	// The mapped linux version must also be the running source version, or the
	// running image is not this package.
	if img.MappedLinuxVersion != procVer {
		return "", "", false, fmt.Sprintf("mapped linux version %q differs from the running %q (image replaced after boot?)", img.MappedLinuxVersion, procVer)
	}
	return "linux", procVer, true, ""
}

// stripBinNMU removes a trailing Debian binNMU suffix ("+bN") used only for the
// signed-wrapper/linux version equality check (§7). It is never applied to the
// version used for CVE comparison.
func stripBinNMU(v string) string {
	if i := strings.LastIndex(v, "+b"); i >= 0 {
		suffix := v[i+2:]
		if suffix != "" && isAllDigits(suffix) {
			return v[:i]
		}
	}
	return v
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// parseProcVersion extracts the running release and Debian source version from
// a /proc/version line of the form
// "Linux version <release> (...) ... Debian <source-version> (...)".
func parseProcVersion(s string) (release, sourceVersion string, ok bool) {
	fields := strings.Fields(s)
	if len(fields) < 3 || fields[0] != "Linux" || fields[1] != "version" {
		return "", "", false
	}
	release = fields[2]
	for i := 3; i < len(fields)-1; i++ {
		if fields[i] == "Debian" {
			sourceVersion = fields[i+1]
			break
		}
	}
	if release == "" || sourceVersion == "" {
		return "", "", false
	}
	return release, sourceVersion, true
}

// imageBinaryRelease returns the kernel release a Debian image binary package
// name encodes, e.g. "linux-image-6.1.0-28-amd64" -> "6.1.0-28-amd64". The
// "-unsigned" marker (Debian places it after the release, unlike Ubuntu's
// "linux-image-unsigned-") is tolerated at either position.
func imageBinaryRelease(name string) (string, bool) {
	base, _, _ := strings.Cut(name, ":")
	rel := strings.TrimPrefix(base, "linux-image-")
	if rel == base {
		return "", false
	}
	rel = strings.TrimPrefix(rel, "unsigned-")
	rel = strings.TrimSuffix(rel, "-unsigned")
	if _, _, ok := splitKernelRelease(rel); !ok {
		return "", false
	}
	return rel, true
}

// debianKernelFindings produces the fail-closed running-kernel finding for a
// Debian host and the informational list of installed kernel images. With no
// boot-time attestation wired into the inventory, provenance is always
// unproved, so the running kernel is one UNKNOWN finding and every installed
// image is listed informationally (never scored), exactly as §7 and the F7
// rule require when the running image cannot be positively identified.
func debianKernelFindings(inv inventory.Inventory) ([]Finding, []NonRunningKernelImage) {
	ev := DebianKernelEvidence{
		UnameRelease: inv.Kernel.Running,
		Arch:         inv.Arch,
		// ProcVersion/BootImageAttested/Image are not collected by the current
		// inventory, so provenance is unproved (fail-closed §7).
	}
	_, _, proven, reason := debianKernelProvenance(ev)
	detail := "running kernel provenance could not be established; exposure is unknown, not clean"
	if reason != "" {
		detail = reason + "; exposure is unknown, not clean"
	}
	// proven is never true here (no attestation wired); the branch documents
	// that a proven kernel would be scored on the normal path instead.
	_ = proven
	findings := []Finding{{
		SourcePackage:    "linux",
		InstalledVersion: "",
		Exposure:         Unknown,
		ExposureDetail:   detail,
		Source:           "system",
		Remediation:      Remediation{Status: RemediationUnknown, Detail: "kernel provenance unresolved; remediation not assessable"},
		fixUnverifiable:  true,
	}}

	var images []NonRunningKernelImage
	seen := make(map[string]bool)
	for _, p := range inv.Packages {
		if !isKernelImageBinary(p.BinaryPackage) {
			continue
		}
		name, _, _ := strings.Cut(p.BinaryPackage, ":")
		if seen[name] {
			continue
		}
		seen[name] = true
		images = append(images, NonRunningKernelImage{
			BinaryPackage: name,
			SourcePackage: p.SourcePackage,
			SourceVersion: p.SourceVersion,
		})
	}
	return findings, images
}
