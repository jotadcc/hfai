package correlate

import (
	"github.com/jotadcc/hfai/internal/inventory"
	"regexp"
	"sort"
	"strings"
)

type ovalTruth uint8

const (
	ovalUnknown ovalTruth = iota
	ovalFalse
	ovalTrue
)

func ovalNot(v ovalTruth) ovalTruth {
	if v == ovalTrue {
		return ovalFalse
	}
	if v == ovalFalse {
		return ovalTrue
	}
	return ovalUnknown
}
func (m *OVALModel) eval(n *OVALNode, inv inventory.Inventory, seen map[string]bool, depth int) ovalTruth {
	if n == nil || depth > 16 {
		return ovalUnknown
	}
	v := ovalUnknown
	switch n.Kind {
	case "criteria":
		if n.Operator != "" && n.Operator != "AND" && n.Operator != "OR" {
			break
		}
		isOr := n.Operator == "OR"
		if isOr {
			v = ovalFalse
		} else {
			v = ovalTrue
		}
		for _, c := range n.Children {
			x := m.eval(c, inv, seen, depth)
			if isOr {
				if x == ovalTrue {
					v = ovalTrue
					break
				}
				if x == ovalUnknown {
					v = ovalUnknown
				}
			} else {
				if x == ovalFalse {
					v = ovalFalse
					break
				}
				if x == ovalUnknown {
					v = ovalUnknown
				}
			}
		}
	case "extend_definition":
		d := m.Definitions[n.DefRef]
		if d == nil || seen[n.DefRef] {
			break
		}
		seen[n.DefRef] = true
		if d.Class == "inventory" {
			if inv.Release.VersionCodename == m.Codename {
				v = ovalTrue
			} else {
				v = ovalFalse
			}
		} else {
			v = m.eval(d.Criteria, inv, seen, depth+1)
		}
		delete(seen, n.DefRef)
	case "criterion":
		t, ok := m.Tests[n.TestRef]
		if !ok {
			break
		}
		if t.Kind == "uname_test" || t.Kind == "variable_test" {
			v = m.evalKernelTest(t, inv)
			break
		}
		if t.Kind != "dpkginfo_test" {
			break
		}
		o, ok := m.Objects[t.ObjectRef]
		if !ok {
			break
		}
		names := m.Variables[o.VarRef]
		if o.Name != "" {
			names = []string{o.Name}
		}
		if len(names) == 0 {
			break
		}
		t.CheckExistence = strings.ReplaceAll(t.CheckExistence, "_", " ")
		if t.CheckExistence != "" && t.CheckExistence != "at least one exists" && t.CheckExistence != "all exist" && t.CheckExistence != "none exist" && t.CheckExistence != "only one exists" {
			break
		}
		if t.Check != "" && t.Check != "at least one" && t.Check != "all" {
			break
		}
		var matched, good, bad, unknown int
		for _, p := range inv.Packages {
			for _, name := range names {
				if p.BinaryPackage != name {
					continue
				}
				matched++
				if len(t.StateRefs) == 0 {
					good++
					continue
				}
				if len(t.StateRefs) != 1 {
					unknown++
					continue
				}
				s, ok := m.States[t.StateRefs[0]]
				if !ok || s.Operation != "less than" {
					unknown++
					continue
				}
				cmp, err := compareVersions(p.BinaryVersion, s.EVR)
				if err != nil {
					unknown++
				} else if cmp < 0 {
					good++
				} else {
					bad++
				}
			}
		}
		if t.CheckExistence == "none exist" {
			if matched == 0 {
				v = ovalTrue
			} else {
				v = ovalFalse
			}
			break
		}
		if t.CheckExistence == "all exist" && matched < len(names) || t.CheckExistence == "only one exists" && matched != 1 || matched == 0 {
			v = ovalFalse
			break
		}
		if t.Check == "all" {
			if bad > 0 {
				v = ovalFalse
			} else if unknown > 0 {
				v = ovalUnknown
			} else {
				v = ovalTrue
			}
		} else {
			if good > 0 {
				v = ovalTrue
			} else if unknown > 0 {
				v = ovalUnknown
			} else {
				v = ovalFalse
			}
		}
	}
	if n.Negate {
		return ovalNot(v)
	}
	return v
}

func (m *OVALModel) advisories(inv inventory.Inventory) (map[string][]Advisory, []CoverageGap) {
	out := map[string][]Advisory{}
	var gaps []CoverageGap
	kernelGap := false
	for _, d := range m.Definitions {
		if d.Class != "vulnerability" {
			continue
		}
		if len(d.CVEs) == 0 {
			gaps = append(gaps, CoverageGap{Source: "oval", Reason: "definition has no CVE " + d.ID})
			continue
		}
		kernelUnresolved := inv.Kernel.ResolvedSourcePackage == "" || inv.Kernel.ResolvedSourceVersion == ""
		if m.kernelOnly(d.Criteria) {
			v := m.eval(d.Criteria, inv, map[string]bool{}, 0)
			if v != ovalFalse && kernelUnresolved {
				kernelGap = true
			}
			continue
		}
		// Mixed definitions (package and kernel branches) are attributed to
		// packages here and to the running kernel by kernelCandidates.
		kernelBranch := ovalFalse
		if m.kernelProjectable(d.Criteria) {
			kernelBranch = m.eval(d.Criteria, kernelProjection(inv), map[string]bool{}, 0)
			if kernelBranch != ovalFalse && kernelUnresolved {
				kernelGap = true
			}
		}
		attributed := false
		var visit func(*OVALNode, ovalTruth)
		visit = func(n *OVALNode, context ovalTruth) {
			if n == nil {
				return
			}
			if n.Negate {
				context = ovalUnknown
			}
			if n.Kind == "criteria" {
				if n.Operator == "OR" {
					for _, c := range n.Children {
						visit(c, context)
					}
					return
				}
				// Under AND, a child's attribution is conditioned on every
				// sibling: non-package siblings (release checks, kernel tests)
				// and the other package tests alike. A child's own test is
				// excluded so it can still report its own fixed version.
				truth := make([]ovalTruth, len(n.Children))
				for i, c := range n.Children {
					truth[i] = m.eval(c, inv, map[string]bool{}, 0)
				}
				for i, c := range n.Children {
					ctx := context
					for j := range n.Children {
						if j == i {
							continue
						}
						if truth[j] == ovalFalse {
							ctx = ovalFalse
						}
						if truth[j] == ovalUnknown && ctx != ovalFalse {
							ctx = ovalUnknown
						}
					}
					visit(c, ctx)
				}
				return
			}
			if n.Kind != "criterion" {
				return
			}
			t, ok := m.Tests[n.TestRef]
			if !ok || t.Kind != "dpkginfo_test" {
				return
			}
			o, ok := m.Objects[t.ObjectRef]
			if !ok {
				return
			}
			names := m.Variables[o.VarRef]
			if o.Name != "" {
				names = []string{o.Name}
			}
			for _, name := range names {
				for _, p := range inv.Packages {
					if p.BinaryPackage != name {
						continue
					}
					v := m.eval(n, inv, map[string]bool{}, 0)
					if context == ovalUnknown {
						v = ovalUnknown
					}
					if context == ovalFalse {
						// A required sibling is false, so the definition cannot
						// hold for this package whatever its own version test says.
						attributed = true
						for _, cve := range d.CVEs {
							a := Advisory{CVE: cve, BinaryPackage: name, Status: "not-affected", Source: "oval", Priority: d.Priority, CVSSBaseScore: d.CVSS}
							if d.PublicDate != "" {
								date := d.PublicDate
								a.DisclosureDate = &date
							}
							out[name] = append(out[name], a)
						}
						continue
					}
					attributed = true
					status := "unknown"
					fixed := ""
					if v == ovalTrue && len(t.StateRefs) == 0 {
						status = "needed"
					} else if len(t.StateRefs) == 1 {
						s := m.States[t.StateRefs[0]]
						if s.Operation == "less than" && v != ovalUnknown {
							status = "released"
							fixed = s.EVR
						}
					}
					if v == ovalFalse && fixed == "" {
						status = "not-affected"
					}
					for _, cve := range d.CVEs {
						a := Advisory{CVE: cve, BinaryPackage: name, Status: status, FixedVersion: fixed, Source: "oval", Priority: d.Priority, CVSSBaseScore: d.CVSS}
						if d.PublicDate != "" {
							date := d.PublicDate
							a.DisclosureDate = &date
						}
						out[name] = append(out[name], a)
					}
				}
			}
		}
		visit(d.Criteria, ovalTrue)
		// A definition that is true or unknown for this host but produced no
		// package advisory (e.g. a mixed kernel/package definition whose
		// kernel branch matched) would otherwise vanish; record it.
		// A definition that is true for this host only through its kernel
		// branches is covered by the kernel candidate (or the kernel gap).
		if !attributed && kernelBranch == ovalFalse {
			switch m.eval(d.Criteria, inv, map[string]bool{}, 0) {
			case ovalUnknown:
				gaps = append(gaps, CoverageGap{Source: "oval", Reason: "unattributed unknown definition " + d.ID})
			case ovalTrue:
				gaps = append(gaps, CoverageGap{Source: "oval", Reason: "unattributed true definition " + d.ID})
			}
		}
	}
	if kernelGap {
		gaps = append(gaps, CoverageGap{Source: "oval", Reason: "kernel not resolved"})
	}
	return out, gaps
}

var kernelReleasePattern = regexp.MustCompile(`^[0-9][0-9.]*-[0-9]+[-\w]+$`)

func (m *OVALModel) evalKernelTest(t OVALTest, inv inventory.Inventory) ovalTruth {
	if !kernelReleasePattern.MatchString(inv.Kernel.Running) || len(t.StateRefs) != 1 || (t.Check != "" && t.Check != "at least one" && t.Check != "all") || (t.CheckExistence != "" && t.CheckExistence != "at_least_one_exists" && t.CheckExistence != "at least one exists" && t.CheckExistence != "all_exist" && t.CheckExistence != "all exist") {
		return ovalUnknown
	}
	o, ok := m.Objects[t.ObjectRef]
	if !ok {
		return ovalUnknown
	}
	s, ok := m.States[t.StateRefs[0]]
	if !ok {
		return ovalUnknown
	}
	if t.Kind == "uname_test" {
		if o.Kind != "uname_object" || len(s.UnameFields) == 0 {
			return ovalUnknown
		}
		result := ovalTrue
		for _, field := range s.UnameFields {
			var value string
			switch field.Name {
			case "os_release":
				if field.Operation != "pattern match" {
					return ovalUnknown
				}
				value = inv.Kernel.Running
			case "machine_class":
				switch inv.Arch {
				case "amd64":
					value = "x86_64"
				case "arm64":
					value = "aarch64"
				case "riscv64":
					value = "riscv64"
				default:
					if result != ovalFalse {
						result = ovalUnknown
					}
				}
				if field.Operation != "" && field.Operation != "equals" && field.Operation != "pattern match" {
					return ovalUnknown
				}
				if value == "" {
					continue
				}
			default:
				return ovalUnknown
			}
			matches := false
			if field.Operation == "pattern match" {
				re, err := regexp.Compile(field.Value)
				if err != nil {
					return ovalUnknown
				}
				matches = re.MatchString(value)
			} else {
				matches = value == field.Value
			}
			if !matches {
				result = ovalFalse
			}
		}
		return result
	}
	if o.Kind != "variable_object" || s.Operation != "less than" || s.Datatype != "debian_evr_string" {
		return ovalUnknown
	}
	lv, ok := m.LocalVariables[o.VarRef]
	if !ok || !lv.Supported || lv.Datatype != "debian_evr_string" || lv.ItemField != "os_release" || m.Objects[lv.ObjectRef].Kind != "uname_object" {
		return ovalUnknown
	}
	re, err := regexp.Compile(lv.Pattern)
	if err != nil || re.NumSubexp() != 1 {
		return ovalUnknown
	}
	match := re.FindStringSubmatch(inv.Kernel.Running)
	if len(match) != 2 || match[1] == "" {
		return ovalUnknown
	}
	cmp, err := compareVersions(lv.Literal+match[1], s.Value)
	if err != nil {
		return ovalUnknown
	}
	if cmp < 0 {
		return ovalTrue
	}
	return ovalFalse
}

// kernelProjection is the inventory used to evaluate only the kernel branches
// of a mixed definition: with no packages, every package test is false.
func kernelProjection(inv inventory.Inventory) inventory.Inventory {
	p := inv
	p.Packages = nil
	return p
}

// kernelProjectable reports whether a mixed definition's kernel branches can
// be evaluated by kernelProjection: it has a kernel test, no negation and no
// "none exist" package test (both would turn "package absent" into true).
func (m *OVALModel) kernelProjectable(n *OVALNode) bool {
	kernel, unsafe := false, false
	var walk func(*OVALNode)
	walk = func(n *OVALNode) {
		if n == nil || unsafe {
			return
		}
		if n.Negate {
			unsafe = true
			return
		}
		if n.Kind == "criterion" {
			t, ok := m.Tests[n.TestRef]
			switch {
			case !ok:
				unsafe = true
			case t.Kind == "uname_test" || t.Kind == "variable_test":
				kernel = true
			case t.Kind == "dpkginfo_test":
				ce := strings.ReplaceAll(t.CheckExistence, "_", " ")
				if ce == "none exist" {
					unsafe = true
				}
			default:
				unsafe = true
			}
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(n)
	return kernel && !unsafe
}

// kernelOnly excludes mixed package definitions from kernel attribution.
func (m *OVALModel) kernelOnly(n *OVALNode) bool {
	found, other := false, false
	var walk func(*OVALNode)
	walk = func(n *OVALNode) {
		if n == nil {
			return
		}
		if n.Kind == "criterion" {
			t, ok := m.Tests[n.TestRef]
			if !ok {
				other = true
			} else if t.Kind == "uname_test" || t.Kind == "variable_test" {
				found = true
			} else {
				other = true
			}
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(n)
	return found && !other
}

type kernelFixResult uint8

const (
	kernelFixNone          kernelFixResult = iota // no published threshold clears the definition
	kernelFixFound                                // abi clears the definition for it and every later ABI
	kernelFixIndeterminate                        // a threshold applies but could not be resolved
)

// kernelFixABI finds the ABI threshold (e.g. "0:6.8.0-149") from which a
// kernel definition that is true for this host stays false. It supports the
// shape Canonical publishes (AND/OR of uname flavor tests and "less than"
// variable tests, no negation) and fails closed to kernelFixIndeterminate on
// anything else.
//
// Candidates are the thresholds of the variable tests on branches that are
// true now. Every variable test is a "less than" comparison, so the
// definition's truth only changes at one of its thresholds; a candidate T is
// accepted only if the definition, re-evaluated with the running release
// moved to T and to every higher threshold in the definition (same flavor,
// same architecture), is false at all of them. The lowest accepted candidate
// wins. No candidate accepted means no published fix for this flavor
// (kernelFixNone), unless some re-evaluation was unknown.
func (m *OVALModel) kernelFixABI(root *OVALNode, inv inventory.Inventory) (string, kernelFixResult) {
	var all, live []string
	negated, bad := false, false
	var collect func(n *OVALNode, onTrue bool)
	collect = func(n *OVALNode, onTrue bool) {
		if n == nil {
			return
		}
		if n.Negate {
			negated = true
		}
		onTrue = onTrue && m.eval(n, inv, map[string]bool{}, 0) == ovalTrue
		if n.Kind == "criterion" {
			t := m.Tests[n.TestRef]
			if t.Kind != "variable_test" {
				return
			}
			if len(t.StateRefs) != 1 || validateDebianVersion(m.States[t.StateRefs[0]].Value) != nil {
				bad = true
				return
			}
			v := m.States[t.StateRefs[0]].Value
			all = append(all, v)
			if onTrue {
				live = append(live, v)
			}
			return
		}
		for _, c := range n.Children {
			collect(c, onTrue)
		}
	}
	collect(root, true)
	switch {
	case len(all) == 0 && !bad:
		return "", kernelFixNone
	case len(live) == 0 && !bad && !negated:
		return "", kernelFixNone
	case bad || negated:
		return "", kernelFixIndeterminate
	}
	_, flavor, ok := splitKernelRelease(inv.Kernel.Running)
	if !ok {
		return "", kernelFixIndeterminate
	}
	if !sortKernelABIs(all) || !sortKernelABIs(live) {
		return "", kernelFixIndeterminate
	}
	unknown := false
	for _, cand := range live {
		clears := true
		for _, th := range all {
			if cmp, _ := compareVersions(th, cand); cmp < 0 {
				continue
			}
			rel, ok := kernelReleaseAt(th, flavor)
			if !ok {
				return "", kernelFixIndeterminate
			}
			hyp := inv
			hyp.Kernel.Running = rel
			switch m.eval(root, hyp, map[string]bool{}, 0) {
			case ovalFalse:
				continue
			case ovalUnknown:
				unknown = true
			}
			clears = false
			break
		}
		if clears {
			return cand, kernelFixFound
		}
	}
	if unknown {
		return "", kernelFixIndeterminate
	}
	return "", kernelFixNone
}

// sortKernelABIs sorts thresholds ascending; false if any pair is
// incomparable.
func sortKernelABIs(abis []string) bool {
	ok := true
	sort.SliceStable(abis, func(i, j int) bool {
		cmp, err := compareVersions(abis[i], abis[j])
		if err != nil {
			ok = false
		}
		return cmp < 0
	})
	return ok
}

// kernelReleaseAt turns an OVAL ABI threshold ("0:6.8.0-149") into the uname
// release a kernel of the given flavor would report at that ABI
// ("6.8.0-149-generic"). Only epoch 0 maps to a uname release.
func kernelReleaseAt(threshold, flavor string) (string, bool) {
	abi := strings.TrimPrefix(threshold, "0:")
	if strings.Contains(abi, ":") {
		return "", false
	}
	if got, ok := kernelABI(abi); !ok || got != abi {
		return "", false
	}
	return abi + "-" + flavor, true
}

func (m *OVALModel) kernelCandidates(inv inventory.Inventory) map[string][]candidate {
	out := map[string][]candidate{}
	if inv.Kernel.ResolvedSourcePackage == "" || inv.Kernel.ResolvedSourceVersion == "" {
		return out
	}
	// Definition order is fixed so ties between definitions for one CVE are
	// resolved the same way on every run.
	ids := make([]string, 0, len(m.Definitions))
	for id := range m.Definitions {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		d := m.Definitions[id]
		if d.Class != "vulnerability" {
			continue
		}
		evalInv := inv
		switch {
		case m.kernelOnly(d.Criteria):
		case m.kernelProjectable(d.Criteria):
			// Mixed definition: only its kernel branches speak for the kernel.
			evalInv = kernelProjection(inv)
		default:
			continue
		}
		v := m.eval(d.Criteria, evalInv, map[string]bool{}, 0)
		if v == ovalFalse {
			continue
		}
		cls := classification{state: Unknown, detail: "kernel criteria could not be evaluated"}
		fixABI := ""
		if v == ovalTrue {
			abi, res := m.kernelFixABI(d.Criteria, evalInv)
			switch res {
			case kernelFixFound:
				// The threshold is a kernel ABI, not a source package version, so it
				// is carried in FixedKernelABI and never in FixedVersion.
				fixABI = abi
				cls = classification{state: VulnerableFixAvailable, detail: "running kernel ABI is below " + abi}
			case kernelFixIndeterminate:
				// The definition carries a fixed-kernel version test, so Canonical
				// published a fix, but which ABI clears this host could not be
				// established: no ABI is recorded and reboot-required stays unknown.
				cls = classification{state: VulnerableFixAvailable, detail: "a fixed kernel is published but the ABI that clears this host could not be determined", kernelFixUnresolved: true}
			default:
				cls = classification{state: VulnerableNoFix, detail: "running kernel matches affected flavor"}
			}
		}
		for _, cve := range d.CVEs {
			a := Advisory{CVE: cve, Source: "oval", Priority: d.Priority, CVSSBaseScore: d.CVSS, FixedKernelABI: fixABI}
			if d.PublicDate != "" {
				date := d.PublicDate
				a.DisclosureDate = &date
			}
			out[cve] = append(out[cve], candidate{adv: a, cls: cls})
		}
	}
	return out
}
