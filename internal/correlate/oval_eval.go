package correlate

import (
	"github.com/jotadcc/hfai/internal/inventory"
	"regexp"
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
		if m.kernelOnly(d.Criteria) {
			v := m.eval(d.Criteria, inv, map[string]bool{}, 0)
			if v != ovalFalse && (inv.Kernel.ResolvedSourcePackage == "" || inv.Kernel.ResolvedSourceVersion == "") {
				kernelGap = true
			}
			continue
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
				for _, c := range n.Children {
					if c.Kind == "criterion" {
						t, ok := m.Tests[c.TestRef]
						if ok && t.Kind == "dpkginfo_test" {
							continue
						}
					}
					x := m.eval(c, inv, map[string]bool{}, 0)
					if x == ovalFalse {
						context = ovalFalse
					}
					if x == ovalUnknown && context != ovalFalse {
						context = ovalUnknown
					}
				}
				for _, c := range n.Children {
					visit(c, context)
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
		if !attributed && m.eval(d.Criteria, inv, map[string]bool{}, 0) == ovalUnknown {
			gaps = append(gaps, CoverageGap{Source: "oval", Reason: "unattributed unknown definition " + d.ID})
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

// kernelFixABI returns the ABI threshold of the kernel variable_test that
// makes a true kernel definition true for this host (e.g. "0:6.8.0-149"), or
// "" when there is none. Only branches that evaluate true are walked, so a
// threshold for another flavor is never picked up. If several thresholds
// apply, the highest wins (the fix must satisfy all of them); if they cannot
// be compared, it fails closed to "" so the finding stays without a fix.
func (m *OVALModel) kernelFixABI(root *OVALNode, inv inventory.Inventory) string {
	best := ""
	failed := false
	var walk func(*OVALNode)
	walk = func(n *OVALNode) {
		if n == nil || failed || n.Negate || m.eval(n, inv, map[string]bool{}, 0) != ovalTrue {
			return
		}
		if n.Kind == "criterion" {
			t := m.Tests[n.TestRef]
			if t.Kind != "variable_test" || len(t.StateRefs) != 1 {
				return
			}
			v := m.States[t.StateRefs[0]].Value
			if v == "" || validateDebianVersion(v) != nil {
				failed = true
				return
			}
			if best == "" {
				best = v
				return
			}
			cmp, err := compareVersions(v, best)
			if err != nil {
				failed = true
				return
			}
			if cmp > 0 {
				best = v
			}
			return
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(root)
	if failed {
		return ""
	}
	return best
}

func (m *OVALModel) kernelCandidates(inv inventory.Inventory) map[string][]candidate {
	out := map[string][]candidate{}
	if inv.Kernel.ResolvedSourcePackage == "" || inv.Kernel.ResolvedSourceVersion == "" {
		return out
	}
	for _, d := range m.Definitions {
		if d.Class != "vulnerability" || !m.kernelOnly(d.Criteria) {
			continue
		}
		v := m.eval(d.Criteria, inv, map[string]bool{}, 0)
		if v == ovalFalse {
			continue
		}
		cls := classification{state: Unknown, detail: "kernel criteria could not be evaluated"}
		fixABI := ""
		if v == ovalTrue {
			cls = classification{state: VulnerableNoFix, detail: "running kernel matches affected flavor"}
			fixABI = m.kernelFixABI(d.Criteria, inv)
			if fixABI != "" {
				// The threshold is a kernel ABI, not a source package version, so it
				// is carried in FixedKernelABI and never in FixedVersion.
				cls = classification{state: VulnerableFixAvailable, detail: "running kernel ABI is below " + fixABI}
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
