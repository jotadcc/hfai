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
		// explained records whether some package reading carries the
		// definition's truth for this host (a vulnerable or uncertain
		// reading). Clean readings alone never explain a true definition.
		explained := false
		emit := func(name, status, fixed string) {
			for _, cve := range d.CVEs {
				a := Advisory{CVE: cve, BinaryPackage: name, Status: status, FixedVersion: fixed, Source: "oval", Priority: d.Priority, CVSSBaseScore: d.CVSS}
				if d.PublicDate != "" {
					date := d.PublicDate
					a.DisclosureDate = &date
				}
				out[name] = append(out[name], a)
			}
		}
		var visit func(n *OVALNode, context ovalTruth, negated bool)
		visit = func(n *OVALNode, context ovalTruth, negated bool) {
			if n == nil {
				return
			}
			if n.Negate {
				negated = true
			}
			if negated {
				// Under a negation a child's own truth no longer says whether the
				// definition holds: every reading below is uncertain.
				context = ovalUnknown
			}
			if n.Kind == "criteria" {
				if n.Operator == "OR" || negated {
					for _, c := range n.Children {
						visit(c, context, negated)
					}
					return
				}
				// Under a positive AND, a child's attribution is conditioned on
				// every sibling: non-package siblings (release checks, kernel
				// tests) and the other package tests alike. A child's own test
				// is excluded so it can still report its own fixed version.
				truth := make([]ovalTruth, len(n.Children))
				falses, unknowns := 0, 0
				for i, c := range n.Children {
					truth[i] = m.eval(c, inv, map[string]bool{}, 0)
					switch truth[i] {
					case ovalFalse:
						falses++
					case ovalUnknown:
						unknowns++
					}
				}
				for i, c := range n.Children {
					f, u := falses, unknowns
					switch truth[i] {
					case ovalFalse:
						f--
					case ovalUnknown:
						u--
					}
					ctx := context
					if f > 0 {
						ctx = ovalFalse
					} else if u > 0 && ctx != ovalFalse {
						ctx = ovalUnknown
					}
					visit(c, ctx, negated)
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
					if context == ovalFalse {
						// A required sibling of a positive AND is false, so the
						// definition cannot hold for this package whatever its own
						// version test says.
						emit(name, "not-affected", "")
						continue
					}
					v := m.eval(n, inv, map[string]bool{}, 0)
					if context == ovalUnknown {
						v = ovalUnknown
					}
					if v != ovalFalse {
						explained = true
					}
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
					emit(name, status, fixed)
				}
			}
		}
		visit(d.Criteria, ovalTrue, false)
		// A definition that is true or unknown for this host must be carried by
		// some reading: a vulnerable/uncertain package reading, or the running
		// kernel (kernelCandidates, or the kernel gap when it is unresolved).
		// Otherwise it would vanish, so it is recorded as a gap.
		if !explained && kernelBranch == ovalFalse {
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

// NeededSourcePackages returns the set of installed source packages for which
// OVAL leaves a `needed` reading on an installed binary. The feeds layer uses
// it to scope the fail-soft CVE Tracker cross-check to the packages a primary
// feed already reports as `needed` (§F4): OVAL readings are only normalized to
// advisories at correlation time, so an OVAL-only `needed` package would
// otherwise be invisible to that scope. This does not merge OVAL advisories
// into the FeedSet; Correlate still does that.
func (m *OVALModel) NeededSourcePackages(inv inventory.Inventory) map[string]bool {
	adv, _ := m.advisories(inv)
	src := make(map[string]string, len(inv.Packages))
	for _, p := range inv.Packages {
		if p.BinaryPackage != "" && p.SourcePackage != "" {
			src[p.BinaryPackage] = p.SourcePackage
		}
	}
	out := map[string]bool{}
	for bin, list := range adv {
		for _, a := range list {
			if a.Status == "needed" {
				if s := src[bin]; s != "" {
					out[s] = true
				}
				break
			}
		}
	}
	return out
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
	kernelFixNone        kernelFixResult = iota // no published threshold clears the definition in the running series
	kernelFixFound                              // abi clears the definition for it and every later ABI of the series
	kernelFixUnsupported                        // outside the supported shape; fix availability is unknown
)

// unameReleaseGrammar is the only os_release pattern shape kernelFixABI
// reasons about, matched as a whole: a literal upstream version, "\-\d+" in
// the ABI position and one group of literal "\-flavor" alternatives, e.g.
// `6\.8\.0\-\d+(\-generic|\-generic\-64k)`. All 60 os_release patterns in
// the noble feed have this shape. Its truth cannot change with the ABI within
// a series, which is what makes re-evaluating at the thresholds exhaustive.
var unameReleaseGrammar = regexp.MustCompile(`^\^?[0-9]+(?:\\\.[0-9]+)*\\-\\d\+\(\\-[a-z0-9]+(?:\\-[a-z0-9]+)*(?:\|\\-[a-z0-9]+(?:\\-[a-z0-9]+)*)*\)\$?$`)

// kernelABICapture is the only local_variable capture the fix analysis
// accepts: the noble feed's "kernel version in evr format" variable (with
// literal "0:"), which captures exactly the upstream+ABI of os_release.
const kernelABICapture = `^([\d|\.]+-\d+)[-|\w]+$`

// kernelFixABI finds the ABI threshold (e.g. "0:6.8.0-149") from which a
// kernel definition that is true for this host stays false, within the
// running kernel's upstream series (6.8.0 for 6.8.0-147-generic). A fix is
// only claimed inside that series: thresholds for other series (HWE kernels
// such as 6.14.0) never apply to it.
//
// Supported shape (everything else is kernelFixUnsupported): AND/OR of uname
// tests whose os_release patterns follow unameReleaseGrammar, machine_class
// fields, and "less than" variable tests with an epoch-0 ABI threshold over
// the kernelABICapture variable; no negation. Within a series every
// ABI-dependent test is then a "less than" comparison, so the definition's
// truth only changes at one of the series' thresholds. A candidate threshold
// T (from a variable test on a branch that is true now) is accepted only if
// the definition, re-evaluated with the running release moved to T and to
// every higher threshold of the series (same flavor, same architecture), is
// false at all of them; the lowest accepted candidate wins.
func (m *OVALModel) kernelFixABI(root *OVALNode, inv inventory.Inventory) (string, kernelFixResult) {
	runABI, flavor, ok := splitKernelRelease(inv.Kernel.Running)
	if !ok {
		return "", kernelFixUnsupported
	}
	series := kernelSeries(runABI)
	var all, live []string
	unsupported := false
	var collect func(n *OVALNode, onTrue bool)
	collect = func(n *OVALNode, onTrue bool) {
		if n == nil || unsupported {
			return
		}
		if n.Negate {
			unsupported = true
			return
		}
		onTrue = onTrue && m.eval(n, inv, map[string]bool{}, 0) == ovalTrue
		if n.Kind == "criterion" {
			t := m.Tests[n.TestRef]
			switch t.Kind {
			case "uname_test":
				if !m.unameABIInvariant(t) {
					unsupported = true
				}
			case "variable_test":
				v, ok := m.kernelThreshold(t)
				if !ok {
					unsupported = true
					return
				}
				if kernelSeries(strings.TrimPrefix(v, "0:")) != series {
					return // another series' threshold never applies here
				}
				all = append(all, v)
				if onTrue {
					live = append(live, v)
				}
			}
			return
		}
		for _, c := range n.Children {
			collect(c, onTrue)
		}
	}
	collect(root, true)
	switch {
	case unsupported:
		return "", kernelFixUnsupported
	case len(live) == 0:
		return "", kernelFixNone
	case !sortKernelABIs(all) || !sortKernelABIs(live):
		return "", kernelFixUnsupported
	}
	for _, cand := range live {
		clears := true
		for _, th := range all {
			if cmp, _ := compareVersions(th, cand); cmp < 0 {
				continue
			}
			hyp := inv
			hyp.Kernel.Running = strings.TrimPrefix(th, "0:") + "-" + flavor
			switch m.eval(root, hyp, map[string]bool{}, 0) {
			case ovalFalse:
				continue
			case ovalUnknown:
				return "", kernelFixUnsupported
			}
			clears = false
			break
		}
		if clears {
			return cand, kernelFixFound
		}
	}
	return "", kernelFixNone
}

// kernelSeries is the upstream part of an upstream+ABI ("6.8.0-149" ->
// "6.8.0"), or "" if it has none.
func kernelSeries(abi string) string {
	i := strings.LastIndex(abi, "-")
	if i <= 0 {
		return ""
	}
	return abi[:i]
}

// unameABIInvariant reports whether a uname test's truth cannot depend on the
// kernel ABI: only machine_class fields and os_release patterns that follow
// unameReleaseGrammar.
func (m *OVALModel) unameABIInvariant(t OVALTest) bool {
	if len(t.StateRefs) != 1 {
		return false
	}
	for _, f := range m.States[t.StateRefs[0]].UnameFields {
		switch f.Name {
		case "machine_class":
		case "os_release":
			if f.Operation != "pattern match" || !unameReleaseGrammar.MatchString(f.Value) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// kernelThreshold returns a variable test's "less than" threshold when the
// test compares the kernelABICapture variable ("0:" + uname upstream+ABI)
// against an epoch-0 upstream+ABI value such as "0:6.8.0-149".
func (m *OVALModel) kernelThreshold(t OVALTest) (string, bool) {
	if len(t.StateRefs) != 1 {
		return "", false
	}
	s := m.States[t.StateRefs[0]]
	if s.Operation != "less than" || s.Datatype != "debian_evr_string" || !strings.HasPrefix(s.Value, "0:") {
		return "", false
	}
	if abi, ok := kernelABI(strings.TrimPrefix(s.Value, "0:")); !ok || "0:"+abi != s.Value {
		return "", false
	}
	lv, ok := m.LocalVariables[m.Objects[t.ObjectRef].VarRef]
	if !ok || !lv.Supported || lv.Literal != "0:" || lv.ItemField != "os_release" || lv.Pattern != kernelABICapture {
		return "", false
	}
	return s.Value, true
}

const detailKernelFixUnknown = "running kernel matches the definition; fix availability could not be determined"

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
		// An unknown evaluation is also a reading whose fix cannot be known:
		// it blocks verification of other readings' fix evidence for the CVE.
		cls := classification{state: Unknown, detail: "kernel criteria could not be evaluated", kernelFixUnresolved: true}
		fixABI := ""
		if v == ovalTrue {
			abi, res := m.kernelFixABI(d.Criteria, evalInv)
			switch res {
			case kernelFixFound:
				// The threshold is a kernel ABI, not a source package version, so it
				// is carried in FixedKernelABI and never in FixedVersion.
				fixABI = abi
				cls = classification{state: VulnerableFixAvailable, detail: "running kernel ABI is below " + abi}
			case kernelFixUnsupported:
				// The running kernel matches, but the definition is outside the
				// shape the fix analysis supports: fix availability is unknown,
				// and no other reading's fix evidence can be verified for this
				// CVE (it might not clear this definition).
				cls = classification{state: Unknown, detail: detailKernelFixUnknown, kernelFixUnresolved: true}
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
