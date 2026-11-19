package system

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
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

type UnsupportedError struct{ Release OSRelease }

func (e *UnsupportedError) Error() string {
	return fmt.Sprintf("unsupported distribution %q version %q; only Ubuntu 24.04 LTS is supported for now", e.Release.ID, e.Release.VersionID)
}
func CheckSupported(r OSRelease) error {
	if r.ID != "ubuntu" || r.VersionID != "24.04" {
		return &UnsupportedError{r}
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
