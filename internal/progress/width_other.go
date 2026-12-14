//go:build !aix && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !solaris

package progress

import "io"

func ioctlWidth(io.Writer) int { return 0 }
