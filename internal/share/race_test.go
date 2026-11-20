//go:build race

package share

// raceEnabled is true when the race detector is on, where render timing is not
// representative. See norace_test.go for the default build.
const raceEnabled = true
