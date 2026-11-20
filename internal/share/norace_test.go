//go:build !race

package share

// raceEnabled is false in normal builds. See race_test.go for the -race build.
const raceEnabled = false
