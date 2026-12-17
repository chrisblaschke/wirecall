//go:build linux || darwin || freebsd

package output

import (
	"os"
	"reflect"
	"syscall"
)

// resizeSignal asks the browser to redraw after the terminal changes size.
var resizeSignal os.Signal = syscall.SIGWINCH

func stopSignals() []os.Signal { return []os.Signal{syscall.SIGTERM, syscall.SIGHUP} }

func ioctl[T any](fd, req uintptr, arg *T) error {
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(reflect.ValueOf(arg).UnsafePointer())); errno != 0 {
		return errno
	}
	return nil
}

func isTerminal(fd uintptr) bool {
	var t syscall.Termios
	return ioctl(fd, ioctlGetTermios, &t) == nil
}

// makeRaw switches the terminal to byte-at-a-time input without echo or
// signal keys, keeping output processing so "\n" still starts a new line.
// The returned function restores the previous state.
func makeRaw(fd uintptr) (func(), error) {
	var old syscall.Termios
	if err := ioctl(fd, ioctlGetTermios, &old); err != nil {
		return nil, err
	}
	raw := old
	raw.Iflag &^= syscall.BRKINT | syscall.ICRNL | syscall.INPCK | syscall.ISTRIP | syscall.IXON
	raw.Lflag &^= syscall.ECHO | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	raw.Cflag |= syscall.CS8
	raw.Cc[syscall.VMIN] = 1
	raw.Cc[syscall.VTIME] = 0
	if err := ioctl(fd, ioctlSetTermios, &raw); err != nil {
		return nil, err
	}
	return func() { ioctl(fd, ioctlSetTermios, &old) }, nil
}

func termSize(fd uintptr) (width, height int, ok bool) {
	var ws struct{ Row, Col, X, Y uint16 }
	if err := ioctl(fd, syscall.TIOCGWINSZ, &ws); err != nil || ws.Col == 0 || ws.Row == 0 {
		return 0, 0, false
	}
	return int(ws.Col), int(ws.Row), true
}
