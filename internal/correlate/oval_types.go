package correlate

type OVALModel struct {
	Codename       string
	Definitions    map[string]*OVALDefinition
	Tests          map[string]OVALTest
	Objects        map[string]OVALObject
	States         map[string]OVALState
	Variables      map[string][]string
	LocalVariables map[string]OVALLocalVariable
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
type OVALObject struct{ Kind, Name, VarRef string }
type OVALState struct {
	EVR, Operation, Value, Datatype string
	UnameFields                     []OVALUnameField
}
type OVALUnameField struct{ Name, Operation, Value string }
type OVALLocalVariable struct {
	Literal, Pattern, ObjectRef, ItemField, Datatype string
	Supported                                        bool
}
