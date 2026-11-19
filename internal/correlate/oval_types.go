package correlate

type OVALModel struct {
	Codename    string
	Definitions map[string]*OVALDefinition
	Tests       map[string]OVALTest
	Objects     map[string]OVALObject
	States      map[string]OVALState
	Variables   map[string][]string
}
type OVALDefinition struct {
	ID, Class, Priority, PublicDate string
	CVEs                            []string
	CVSS                            *float64
	Criteria                        *OVALNode
}
type OVALNode struct {
	Kind, Operator, TestRef, DefRef string
	Negate, ApplicabilityCheck      bool
	Children                        []*OVALNode
}
type OVALTest struct {
	Kind, Check, CheckExistence, ObjectRef string
	StateRefs                              []string
}
type OVALObject struct{ Name, VarRef string }
type OVALState struct{ EVR, Operation, Value string }
