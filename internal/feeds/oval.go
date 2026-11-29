package feeds

import (
	"compress/bzip2"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/jotadcc/hfai/internal/correlate"
)

func ParseOVALBzip2(r io.Reader, codename string) (*correlate.OVALModel, error) {
	return parseOVAL(bzip2.NewReader(r), codename)
}

// ovalArchiveUsable is a cheap Validate hook for the OVAL feed: it streams the
// bzip2 XML and returns nil as soon as it sees one vulnerability definition,
// without building the full model. Like the OSV hook it exists so a fresh
// download or cached blob is confirmed usable without a second full parse (the
// cache runs Validate on every read); ovalUsable requires only one vulnerability
// definition, so the early return is an equivalent usability signal.
func ovalArchiveUsable(r io.Reader) error {
	return ovalStreamUsable(bzip2.NewReader(r))
}

// ovalStreamUsable scans a decompressed OVAL XML stream for the first
// vulnerability definition. It is split from ovalArchiveUsable so the scan can
// be tested without a bzip2 writer (the standard library has none).
func ovalStreamUsable(r io.Reader) error {
	dec := xml.NewDecoder(r)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("feeds: read OVAL: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "definition" {
			continue
		}
		for _, a := range se.Attr {
			if a.Name.Local == "class" && a.Value == "vulnerability" {
				return nil
			}
		}
	}
	return errors.New("document has no vulnerability definitions")
}

type ovalNode struct {
	Operation     string `xml:"operation,attr"`
	XMLName       xml.Name
	Value         string     `xml:",chardata"`
	Pattern       string     `xml:"pattern,attr"`
	ObjectRef     string     `xml:"object_ref,attr"`
	ItemField     string     `xml:"item_field,attr"`
	Operator      string     `xml:"operator,attr"`
	Negate        bool       `xml:"negate,attr"`
	TestRef       string     `xml:"test_ref,attr"`
	DefRef        string     `xml:"definition_ref,attr"`
	Applicability bool       `xml:"applicability_check,attr"`
	Children      []ovalNode `xml:",any"`
}

func convertNode(n ovalNode) *correlate.OVALNode {
	out := &correlate.OVALNode{Kind: n.XMLName.Local, Operator: n.Operator, Negate: n.Negate, TestRef: n.TestRef, DefRef: n.DefRef, ApplicabilityCheck: n.Applicability}
	for _, c := range n.Children {
		out.Children = append(out.Children, convertNode(c))
	}
	return out
}
func parseOVAL(r io.Reader, codename string) (*correlate.OVALModel, error) {
	m := &correlate.OVALModel{Codename: codename, Definitions: map[string]*correlate.OVALDefinition{}, Tests: map[string]correlate.OVALTest{}, Objects: map[string]correlate.OVALObject{}, States: map[string]correlate.OVALState{}, Variables: map[string][]string{}, LocalVariables: map[string]correlate.OVALLocalVariable{}}
	dec := xml.NewDecoder(r)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("feeds: read OVAL: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		name := se.Name.Local
		switch {
		case name == "definition":
			var d struct {
				ID       string `xml:"id,attr"`
				Class    string `xml:"class,attr"`
				Metadata struct {
					References []struct {
						Source string `xml:"source,attr"`
						ID     string `xml:"ref_id,attr"`
					} `xml:"reference"`
					Advisory struct {
						PublicDate string `xml:"public_date"`
						CVEs       []struct {
							Priority string `xml:"priority,attr"`
							Score    string `xml:"cvss_score,attr"`
							Value    string `xml:",chardata"`
						} `xml:"cve"`
					} `xml:"advisory"`
				} `xml:"metadata"`
				Criteria ovalNode `xml:"criteria"`
			}
			if err := dec.DecodeElement(&d, &se); err != nil {
				return nil, fmt.Errorf("feeds: decode OVAL definition: %w", err)
			}
			v := &correlate.OVALDefinition{ID: d.ID, Class: d.Class, PublicDate: d.Metadata.Advisory.PublicDate, Criteria: convertNode(d.Criteria)}
			for _, ref := range d.Metadata.References {
				if ref.Source == "CVE" {
					v.CVEs = append(v.CVEs, ref.ID)
				}
			}
			if len(d.Metadata.Advisory.CVEs) > 0 {
				c := d.Metadata.Advisory.CVEs[0]
				v.Priority = c.Priority
				if f, e := strconv.ParseFloat(c.Score, 64); e == nil {
					v.CVSS = &f
				}
			}
			m.Definitions[d.ID] = v
		case strings.HasSuffix(name, "_test"):
			var t struct {
				ID        string `xml:"id,attr"`
				Check     string `xml:"check,attr"`
				Existence string `xml:"check_existence,attr"`
				Object    struct {
					Ref string `xml:"object_ref,attr"`
				} `xml:"object"`
				States []struct {
					Ref string `xml:"state_ref,attr"`
				} `xml:"state"`
			}
			if err := dec.DecodeElement(&t, &se); err != nil {
				return nil, fmt.Errorf("feeds: decode OVAL test: %w", err)
			}
			v := correlate.OVALTest{Kind: name, Check: t.Check, CheckExistence: t.Existence, ObjectRef: t.Object.Ref}
			for _, s := range t.States {
				v.StateRefs = append(v.StateRefs, s.Ref)
			}
			m.Tests[t.ID] = v
		case strings.HasSuffix(name, "_object"):
			var o struct {
				ID     string `xml:"id,attr"`
				VarRef string `xml:"var_ref"`
				Name   struct {
					VarRef string `xml:"var_ref,attr"`
					Value  string `xml:",chardata"`
				} `xml:"name"`
			}
			if err := dec.DecodeElement(&o, &se); err != nil {
				return nil, fmt.Errorf("feeds: decode OVAL object: %w", err)
			}
			m.Objects[o.ID] = correlate.OVALObject{Kind: name, Name: strings.TrimSpace(o.Name.Value), VarRef: func() string {
				if o.VarRef != "" {
					return strings.TrimSpace(o.VarRef)
				}
				return o.Name.VarRef
			}()}
		case strings.HasSuffix(name, "_state"):
			var s struct {
				ID       string     `xml:"id,attr"`
				Children []ovalNode `xml:",any"`
				Value    struct {
					Operation string `xml:"operation,attr"`
					Datatype  string `xml:"datatype,attr"`
					Value     string `xml:",chardata"`
				} `xml:"value"`
				EVR struct {
					Operation string `xml:"operation,attr"`
					Value     string `xml:",chardata"`
				} `xml:"evr"`
			}
			if err := dec.DecodeElement(&s, &se); err != nil {
				return nil, fmt.Errorf("feeds: decode OVAL state: %w", err)
			}
			state := correlate.OVALState{EVR: strings.TrimSpace(s.EVR.Value), Operation: s.EVR.Operation}
			if name == "uname_state" {
				for _, child := range s.Children {
					state.UnameFields = append(state.UnameFields, correlate.OVALUnameField{Name: child.XMLName.Local, Operation: child.Operation, Value: strings.TrimSpace(child.Value)})
				}
			}
			if name == "variable_state" {
				state.Value = strings.TrimSpace(s.Value.Value)
				state.Operation = s.Value.Operation
				state.Datatype = s.Value.Datatype
			}
			m.States[s.ID] = state
		case name == "local_variable":
			var v struct {
				ID       string     `xml:"id,attr"`
				Datatype string     `xml:"datatype,attr"`
				Children []ovalNode `xml:",any"`
			}
			if err := dec.DecodeElement(&v, &se); err != nil {
				return nil, fmt.Errorf("feeds: decode OVAL local variable: %w", err)
			}
			lv := correlate.OVALLocalVariable{Datatype: v.Datatype}
			if len(v.Children) == 1 && v.Children[0].XMLName.Local == "concat" && len(v.Children[0].Children) == 2 {
				a, b := v.Children[0].Children[0], v.Children[0].Children[1]
				if a.XMLName.Local == "literal_component" && b.XMLName.Local == "regex_capture" && len(b.Children) == 1 && b.Children[0].XMLName.Local == "object_component" {
					lv.Literal = a.Value
					lv.Pattern = b.Pattern
					lv.ObjectRef = b.Children[0].ObjectRef
					lv.ItemField = b.Children[0].ItemField
					lv.Supported = true
				}
			}
			m.LocalVariables[v.ID] = lv
		case strings.HasSuffix(name, "_variable"):
			var v struct {
				ID     string   `xml:"id,attr"`
				Values []string `xml:"value"`
			}
			if err := dec.DecodeElement(&v, &se); err != nil {
				return nil, fmt.Errorf("feeds: decode OVAL variable: %w", err)
			}
			m.Variables[v.ID] = v.Values
		}
	}
	return m, nil
}
