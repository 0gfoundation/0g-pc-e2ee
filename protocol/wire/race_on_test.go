//go:build race

package wire_test

// raceEnabled: the race detector allocates on its own; allocation limits allow for it.
const raceEnabled = true
