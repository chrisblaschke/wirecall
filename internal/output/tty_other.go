//go:build !(linux || darwin || freebsd)

package output

import (
	"errors"
	"os"
)

// Raw mode isn't implemented here, so Browse prints the static catalog.
var resizeSignal os.Signal

func stopSignals() []os.Signal { return []os.Signal{os.Interrupt} }

func isTerminal(uintptr) bool { return false }

func makeRaw(uintptr) (func(), error) {
	return nil, errors.New("raw terminal mode is not supported on this platform")
}

func termSize(uintptr) (int, int, bool) { return 0, 0, false }
