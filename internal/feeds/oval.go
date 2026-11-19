package feeds

import (
	"compress/bzip2"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"strconv"

	"github.com/jotadcc/hfai/internal/correlate"
)

// ParseOVALBzip2 decompresses the bzip2 Ubuntu CVE OVAL feed and stream-parses
// it into advisories keyed by source package. OVAL encodes "installed dpkg
// EVR < fixed EVR" as its predicate, so every advisory it yields has Status
// "released" with the fixed version from the referenced state.
//
// The document is parsed one top-level element at a time via a token decoder
// so the ~265 MB decompressed noble feed is never held in memory at once;
// only the small id-keyed maps needed to join definition→test→object/state
// are retained.
func ParseOVALBzip2(r io.Reader, codename string) (map[string][]correlate.Advisory, error) {
	return parseOVAL(bzip2.NewReader(r), codename)
}

// ovalObjectCommentPkg extracts the package name from an object comment such
// as "The 'needrestart' package binary", used when the object's name is not
// inline but held in a variable the excerpt may not carry.
var ovalObjectCommentPkg = regexp.MustCompile(`'([^']+)'`)

type ovalDefinition struct {
	Metadata struct {
		Title      string `xml:"title"`
		References []struct {
			Source string `xml:"source,attr"`
			RefID  string `xml:"ref_id,attr"`
		} `xml:"reference"`
		Advisory struct {
			PublicDate string `xml:"public_date"`
			CVE        []struct {
				Priority  string `xml:"priority,attr"`
				CVSSScore string `xml:"cvss_score,attr"`
				Public    string `xml:"public,attr"`
				Value     string `xml:",chardata"`
			} `xml:"cve"`
		} `xml:"advisory"`
	} `xml:"metadata"`
	Criteria ovalCriteria `xml:"criteria"`
}

type ovalCriteria struct {
	Operator   string     `xml:"operator,attr"`
	Negate     bool       `xml:"negate,attr"`
	Extensions []struct{} `xml:"extend_definition"`
	Criterions []struct {
		TestRef string `xml:"test_ref,attr"`
		Negate  bool   `xml:"negate,attr"`
		Comment string `xml:"comment,attr"`
	} `xml:"criterion"`
	Nested []ovalCriteria `xml:"criteria"`
}

func (c ovalCriteria) testRefs() []string {
	var out []string
	for _, cr := range c.Criterions {
		out = append(out, cr.TestRef)
	}
	for _, n := range c.Nested {
		out = append(out, n.testRefs()...)
	}
	return out
}

type ovalTest struct {
	ID     string `xml:"id,attr"`
	Object struct {
		ObjectRef string `xml:"object_ref,attr"`
	} `xml:"object"`
	State struct {
		StateRef string `xml:"state_ref,attr"`
	} `xml:"state"`
}

type ovalObject struct {
	ID      string `xml:"id,attr"`
	Comment string `xml:"comment,attr"`
	Name    struct {
		VarRef string `xml:"var_ref,attr"`
		Value  string `xml:",chardata"`
	} `xml:"name"`
}

type ovalState struct {
	ID  string `xml:"id,attr"`
	EVR struct {
		Operation string `xml:"operation,attr"`
		Value     string `xml:",chardata"`
	} `xml:"evr"`
}

type ovalVariable struct {
	ID     string   `xml:"id,attr"`
	Values []string `xml:"value"`
}

func parseOVAL(r io.Reader, codename string) (map[string][]correlate.Advisory, error) {
	dec := xml.NewDecoder(r)

	var defs []ovalDefinition
	tests := map[string]ovalTest{}
	objects := map[string]ovalObject{}
	states := map[string]ovalState{}
	variables := map[string][]string{}

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("feeds: read OVAL token: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "definition":
			var d ovalDefinition
			if err := dec.DecodeElement(&d, &se); err != nil {
				return nil, fmt.Errorf("feeds: decode OVAL definition: %w", err)
			}
			defs = append(defs, d)
		case "dpkginfo_test":
			var t ovalTest
			if err := dec.DecodeElement(&t, &se); err != nil {
				return nil, fmt.Errorf("feeds: decode OVAL test: %w", err)
			}
			tests[t.ID] = t
		case "dpkginfo_object":
			var o ovalObject
			if err := dec.DecodeElement(&o, &se); err != nil {
				return nil, fmt.Errorf("feeds: decode OVAL object: %w", err)
			}
			objects[o.ID] = o
		case "dpkginfo_state":
			var s ovalState
			if err := dec.DecodeElement(&s, &se); err != nil {
				return nil, fmt.Errorf("feeds: decode OVAL state: %w", err)
			}
			states[s.ID] = s
		case "constant_variable", "local_variable", "external_variable":
			var v ovalVariable
			if err := dec.DecodeElement(&v, &se); err != nil {
				return nil, fmt.Errorf("feeds: decode OVAL variable: %w", err)
			}
			variables[v.ID] = v.Values
		}
	}

	out := make(map[string][]correlate.Advisory)
	for _, d := range defs {
		cve := refID(d.Metadata.References, "CVE")
		if cve == "" {
			continue
		}
		priority, cvss := ovalPriorityCVSS(d)
		disclosure := nonEmptyPtr(d.Metadata.Advisory.PublicDate)
		if !d.Criteria.supported() {
			return nil, fmt.Errorf("feeds: unsupported OVAL criteria for %s", cve)
		}
		for _, ref := range d.Criteria.testRefs() {
			t, ok := tests[ref]
			if !ok {
				return nil, fmt.Errorf("feeds: unresolved OVAL test %s", ref)
			}
			st, ok := states[t.State.StateRef]
			if !ok || st.EVR.Value == "" || st.EVR.Operation != "less than" {
				return nil, fmt.Errorf("feeds: unsupported OVAL state for %s", ref)
			}
			obj, ok := objects[t.Object.ObjectRef]
			names := objectPackageNames(obj, variables)
			if !ok || len(names) == 0 {
				return nil, fmt.Errorf("feeds: unresolved OVAL object for %s", ref)
			}
			for _, name := range names {
				out[name] = append(out[name], correlate.Advisory{
					CVE:            cve,
					BinaryPackage:  name,
					Status:         "released",
					FixedVersion:   st.EVR.Value,
					Source:         "oval",
					Priority:       priority,
					DisclosureDate: disclosure,
					CVSSBaseScore:  cvss,
				})
			}
		}
	}
	return out, nil
}

func refID(refs []struct {
	Source string `xml:"source,attr"`
	RefID  string `xml:"ref_id,attr"`
}, source string) string {
	for _, r := range refs {
		if r.Source == source {
			return r.RefID
		}
	}
	return ""
}

func ovalPriorityCVSS(d ovalDefinition) (string, *float64) {
	if len(d.Metadata.Advisory.CVE) == 0 {
		return "", nil
	}
	c := d.Metadata.Advisory.CVE[0]
	var cvss *float64
	if c.CVSSScore != "" {
		if f, err := strconv.ParseFloat(c.CVSSScore, 64); err == nil {
			cvss = &f
		}
	}
	return c.Priority, cvss
}

// objectPackageNames resolves a dpkginfo object to its source package
// name(s): inline name, else a referenced variable's values, else the name
// quoted in the object comment as a last resort.
func objectPackageNames(obj ovalObject, variables map[string][]string) []string {
	if name := trimName(obj.Name.Value); name != "" {
		return []string{name}
	}
	if obj.Name.VarRef != "" {
		if vals := variables[obj.Name.VarRef]; len(vals) > 0 {
			return vals
		}
	}
	if m := ovalObjectCommentPkg.FindStringSubmatch(obj.Comment); m != nil {
		return []string{m[1]}
	}
	return nil
}

func trimName(s string) string {
	// chardata may include surrounding whitespace from pretty-printed XML.
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\n' || s[0] == '\t' || s[0] == '\r') {
		s = s[1:]
	}
	for len(s) > 0 {
		last := s[len(s)-1]
		if last == ' ' || last == '\n' || last == '\t' || last == '\r' {
			s = s[:len(s)-1]
			continue
		}
		break
	}
	return s
}

func (c ovalCriteria) supported() bool {
	if c.Negate || len(c.Extensions) > 0 || (c.Operator != "" && c.Operator != "OR") {
		return false
	}
	for _, x := range c.Criterions {
		if x.Negate {
			return false
		}
	}
	for _, n := range c.Nested {
		if !n.supported() {
			return false
		}
	}
	return true
}
