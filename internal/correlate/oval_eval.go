package correlate

import (
	"github.com/jotadcc/hfai/internal/inventory"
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
		if !ok || t.Kind != "dpkginfo_test" {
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
	for _, d := range m.Definitions {
		if d.Class != "vulnerability" {
			continue
		}
		if len(d.CVEs) == 0 {
			gaps = append(gaps, CoverageGap{Source: "oval", Reason: "definition has no CVE " + d.ID})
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
	return out, gaps
}
