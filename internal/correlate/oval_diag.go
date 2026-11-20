package correlate

import "github.com/jotadcc/hfai/internal/inventory"

// OVALDefinitionTruth evaluates one definition's criteria against inv and
// returns "true", "false" or "unknown". It is a diagnostic used to measure
// how much of a real feed the evaluator can resolve; correlation itself goes
// through Correlate.
func (m *OVALModel) OVALDefinitionTruth(id string, inv inventory.Inventory) string {
	d := m.Definitions[id]
	if d == nil {
		return "unknown"
	}
	switch m.eval(d.Criteria, inv, map[string]bool{}, 0) {
	case ovalTrue:
		return "true"
	case ovalFalse:
		return "false"
	default:
		return "unknown"
	}
}
