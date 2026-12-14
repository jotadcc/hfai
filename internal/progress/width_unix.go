//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package progress

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func ioctlWidth(out io.Writer) int {
	f, ok := out.(*os.File)
	if !ok {
		return 0
	}
	size, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return 0
	}
	return int(size.Col)
}
