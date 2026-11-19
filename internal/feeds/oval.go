package feeds

import (
	"compress/bzip2"
	"encoding/xml"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/jotadcc/hfai/internal/correlate"
)

func ParseOVALBzip2(r io.Reader, codename string) (*correlate.OVALModel, error) {
	return parseOVAL(bzip2.NewReader(r), codename)
}

type ovalNode struct {
	XMLName       xml.Name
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
	m := &correlate.OVALModel{Codename: codename, Definitions: map[string]*correlate.OVALDefinition{}, Tests: map[string]correlate.OVALTest{}, Objects: map[string]correlate.OVALObject{}, States: map[string]correlate.OVALState{}, Variables: map[string][]string{}}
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
				ID   string `xml:"id,attr"`
				Name struct {
					VarRef string `xml:"var_ref,attr"`
					Value  string `xml:",chardata"`
				} `xml:"name"`
			}
			if err := dec.DecodeElement(&o, &se); err != nil {
				return nil, fmt.Errorf("feeds: decode OVAL object: %w", err)
			}
			m.Objects[o.ID] = correlate.OVALObject{Name: strings.TrimSpace(o.Name.Value), VarRef: o.Name.VarRef}
		case strings.HasSuffix(name, "_state"):
			var s struct {
				ID  string `xml:"id,attr"`
				EVR struct {
					Operation string `xml:"operation,attr"`
					Value     string `xml:",chardata"`
				} `xml:"evr"`
			}
			if err := dec.DecodeElement(&s, &se); err != nil {
				return nil, fmt.Errorf("feeds: decode OVAL state: %w", err)
			}
			m.States[s.ID] = correlate.OVALState{EVR: strings.TrimSpace(s.EVR.Value), Operation: s.EVR.Operation}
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
