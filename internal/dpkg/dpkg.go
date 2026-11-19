package dpkg

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"

	"github.com/jotadcc/hfai/internal/system"
)

type ResolvedPackage struct{ BinaryPackage, BinaryVersion, SourcePackage, SourceVersion string }
type Runner func(context.Context, string, ...string) ([]byte, error)

const queryFormat = "${source:Package}|${source:Version}|${binary:Package}|${Version}|${Architecture}|${Status}\n"

func Query(ctx context.Context, runner Runner) ([]ResolvedPackage, error) {
	if runner == nil {
		runner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).Output()
		}
	}
	data, err := runner(ctx, "dpkg-query", "-W", "-f="+queryFormat)
	if err != nil {
		return nil, fmt.Errorf("dpkg: query installed packages: %w", err)
	}
	return Parse(strings.NewReader(string(data)))
}
func Parse(r io.Reader) ([]ResolvedPackage, error) {
	var out []ResolvedPackage
	seen := make(map[ResolvedPackage]bool)
	s := bufio.NewScanner(r)
	for line := 1; s.Scan(); line++ {
		text := strings.TrimSuffix(s.Text(), "\r")
		if strings.TrimSpace(text) == "" {
			continue
		}
		fields := strings.Split(text, "|")
		if len(fields) != 6 {
			return nil, fmt.Errorf("dpkg: line %d: expected 6 fields, got %d", line, len(fields))
		}
		if fields[5] != "install ok installed" {
			continue
		}
		name := fields[2]
		if name == "" {
			name = "<unknown>"
		}
		if fields[2] == "" || fields[3] == "" || fields[4] == "" || fields[5] == "" {
			return nil, fmt.Errorf("dpkg: package %s line %d: missing required field", name, line)
		}
		p := ResolvedPackage{BinaryPackage: fields[2], BinaryVersion: fields[3], SourcePackage: fields[0], SourceVersion: fields[1]}
		// Only when both source fields are empty can the binary identity stand in for them.
		if p.SourcePackage == "" && p.SourceVersion == "" {
			p.SourcePackage = strings.SplitN(p.BinaryPackage, ":", 2)[0]
			p.SourceVersion = p.BinaryVersion
		}
		if p.SourcePackage == "" || p.SourceVersion == "" {
			return nil, fmt.Errorf("dpkg: package %s line %d: incomplete source identity", name, line)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if err := s.Err(); err != nil {
		return nil, fmt.Errorf("dpkg: read query output: %w", err)
	}
	return out, nil
}

// ResolveKernel compares numeric runs in image ABI names to choose the newest installed image.
// This is a simple natural ordering, not Debian version comparison; livepatch is not checked.
func ResolveKernel(running string, pkgs []ResolvedPackage) system.KernelInfo {
	k := system.KernelInfo{Running: running}
	newest := ""
	for _, p := range pkgs {
		name := strings.SplitN(p.BinaryPackage, ":", 2)[0]
		if name == "linux-image-"+running || name == "linux-image-unsigned-"+running {
			k.RunningBinaryPackage = p.BinaryPackage
			k.ResolvedSourcePackage = p.SourcePackage
			k.ResolvedSourceVersion = p.SourceVersion
		}
		abi := strings.TrimPrefix(name, "linux-image-")
		if abi == name {
			continue
		}
		abi = strings.TrimPrefix(abi, "unsigned-")
		if len(abi) == 0 || abi[0] < '0' || abi[0] > '9' {
			continue
		}
		if newest == "" || naturalLess(newest, abi) {
			newest = abi
			k.InstalledNewestBinaryPackage = p.BinaryPackage
		}
	}
	return k
}
func naturalLess(a, b string) bool {
	for len(a) > 0 && len(b) > 0 {
		if a[0] >= '0' && a[0] <= '9' && b[0] >= '0' && b[0] <= '9' {
			i, j := 0, 0
			for i < len(a) && a[i] >= '0' && a[i] <= '9' {
				i++
			}
			for j < len(b) && b[j] >= '0' && b[j] <= '9' {
				j++
			}
			x, y := strings.TrimLeft(a[:i], "0"), strings.TrimLeft(b[:j], "0")
			if len(x) != len(y) {
				return len(x) < len(y)
			}
			if x != y {
				return x < y
			}
			a, b = a[i:], b[j:]
			continue
		}
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		a, b = a[1:], b[1:]
	}
	return len(a) < len(b)
}
