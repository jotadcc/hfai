package correlate

import "github.com/jotadcc/hfai/internal/inventory"

// WantedAdvisoryKeys returns every key the engine may look up in
// FeedSet.Advisories for inv: the map is keyed by source-package name, and
// Correlate only ever reads it by
//
//   - each installed source package (the per-(source,version) package loop),
//   - each installed binary package (binary-keyed advisories), and
//   - each kernel source alias of every installed kernel image variant plus the
//     running kernel's variant (advisoriesForKernelImage / the image-driven
//     pass resolve a kernel CVE under linux / linux-signed / linux-meta and the
//     hwe/flavor equivalents, none of which need be an installed source).
//
// A feed loader may use it to drop advisories for source packages that cannot
// affect this inventory before they are ever stored, which is where almost all
// of the OSV archive's memory goes. Returning a superset is always safe — it
// only means fewer advisories are dropped; returning too little would hide
// exposure, so every lookup Correlate performs is mirrored here. The engine's
// own results do not depend on this set: it only governs which advisories a
// loader bothers to keep, and the engine reads exactly these keys regardless.
func WantedAdvisoryKeys(inv inventory.Inventory) map[string]bool {
	keys := make(map[string]bool)
	for _, p := range inv.Packages {
		if p.SourcePackage != "" {
			keys[p.SourcePackage] = true
		}
		if p.BinaryPackage != "" {
			keys[p.BinaryPackage] = true
		}
	}
	addKernelAliases := func(variant string) {
		for _, alias := range kernelSourceAliases(variant) {
			keys[alias] = true
		}
	}
	for _, img := range distinctInstalledKernelImages(inv) {
		addKernelAliases(img.variant)
	}
	// The running kernel's variant, even if no bootable image of it was
	// enumerated (e.g. its source version carries no parseable ABI), so its
	// alias-keyed advisories are never dropped before correlation can fail
	// closed on them.
	if inv.Kernel.ResolvedSourcePackage != "" {
		addKernelAliases(kernelVariant(inv.Kernel.ResolvedSourcePackage))
	}
	return keys
}
