package system

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/jotadcc/hfai/internal/distro"
)

type OSRelease struct{ ID, VersionID, VersionCodename string }
type KernelInfo struct {
	Running                      string
	RunningBinaryPackage         string
	ResolvedSourcePackage        string
	ResolvedSourceVersion        string
	InstalledNewestBinaryPackage string
	LivepatchApplied             *bool
}

// UnsupportedError reports an os-release that is not a supported, non-rejected
// registry release (internal/distro). Reason is set when the release is
// recognized but explicitly rejected (e.g. end of life); "" otherwise, in
// which case Error lists every currently supported release so the message
// can never drift from the registry.
type UnsupportedError struct {
	Release OSRelease
	Reason  string
}

func (e *UnsupportedError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("unsupported release %s %s (%s): %s", e.Release.ID, e.Release.VersionID, e.Release.VersionCodename, e.Reason)
	}
	return fmt.Sprintf("unsupported distribution %q version %q; supported releases: %s", e.Release.ID, e.Release.VersionID, distro.SupportedList())
}

// CheckSupported looks up r in the release registry. ID_LIKE is never
// consulted (see distro.Lookup): a derivative reports its own ID and is
// rejected like any other release the registry does not recognize.
func CheckSupported(r OSRelease) error {
	rel, found := distro.Lookup(r.ID, r.VersionID, r.VersionCodename)
	if !found {
		return &UnsupportedError{Release: r}
	}
	if rel.Rejected {
		return &UnsupportedError{Release: r, Reason: rel.RejectReason}
	}
	return nil
}

// ParseOSRelease parses the shell-style assignments used in os-release without executing them.
func ParseOSRelease(r io.Reader) (OSRelease, error) {
	var out OSRelease
	s := bufio.NewScanner(r)
	for line := 1; s.Scan(); line++ {
		text := strings.TrimSpace(s.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		key, value, ok := strings.Cut(text, "=")
		if !ok || key == "" || strings.TrimSpace(key) != key {
			return out, fmt.Errorf("system: os-release line %d: invalid assignment", line)
		}
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, "\"") || strings.HasPrefix(value, "'") {
			quote := value[0]
			var b strings.Builder
			closed := false
			for i := 1; i < len(value); i++ {
				c := value[i]
				if c == quote {
					if strings.TrimSpace(value[i+1:]) != "" {
						return out, fmt.Errorf("system: os-release line %d: trailing text", line)
					}
					closed = true
					break
				}
				if c == '\\' && quote == '"' && i+1 < len(value) && strings.ContainsRune("\\\"$`", rune(value[i+1])) {
					i++
					c = value[i]
				}
				b.WriteByte(c)
			}
			if !closed {
				return out, fmt.Errorf("system: os-release line %d: unterminated quote", line)
			}
			value = b.String()
		}
		switch key {
		case "ID":
			out.ID = value
		case "VERSION_ID":
			out.VersionID = value
		case "VERSION_CODENAME":
			out.VersionCodename = value
		}
	}
	if err := s.Err(); err != nil {
		return out, fmt.Errorf("system: read os-release: %w", err)
	}
	return out, nil
}

type Dependencies struct {
	ReadFile func(string) ([]byte, error)
	GOARCH   string
}

func Detect(d Dependencies) (OSRelease, string, KernelInfo, error) {
	read := d.ReadFile
	if read == nil {
		read = os.ReadFile
	}
	arch := d.GOARCH
	if arch == "" {
		arch = runtime.GOARCH
	}
	data, err := read("/etc/os-release")
	if err != nil {
		return OSRelease{}, "", KernelInfo{}, fmt.Errorf("system: read os-release: %w", err)
	}
	release, err := ParseOSRelease(strings.NewReader(string(data)))
	if err != nil {
		return OSRelease{}, "", KernelInfo{}, err
	}
	if err := CheckSupported(release); err != nil {
		return release, "", KernelInfo{}, err
	}
	if arch != "amd64" && arch != "arm64" {
		return release, "", KernelInfo{}, fmt.Errorf("system: unsupported architecture %q", arch)
	}
	kernel, err := read("/proc/sys/kernel/osrelease")
	if err != nil {
		return release, "", KernelInfo{}, fmt.Errorf("system: read running kernel: %w", err)
	}
	running := strings.TrimSpace(string(kernel))
	if running == "" {
		return release, "", KernelInfo{}, fmt.Errorf("system: running kernel is empty")
	}
	return release, arch, KernelInfo{Running: running}, nil
}
