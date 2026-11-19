package inventory

import (
	"context"
	"fmt"
	"github.com/jotadcc/hfai/internal/dpkg"
	"github.com/jotadcc/hfai/internal/system"
)

type Inventory struct {
	Release  system.OSRelease
	Arch     string
	Kernel   system.KernelInfo
	Packages []dpkg.ResolvedPackage
}
type Dependencies struct {
	System system.Dependencies
	Runner dpkg.Runner
}

func Collect(ctx context.Context, deps Dependencies) (Inventory, error) {
	release, arch, kernel, err := system.Detect(deps.System)
	if err != nil {
		return Inventory{}, fmt.Errorf("inventory: detect system: %w", err)
	}
	packages, err := dpkg.Query(ctx, deps.Runner)
	if err != nil {
		return Inventory{}, fmt.Errorf("inventory: collect packages: %w", err)
	}
	return Inventory{Release: release, Arch: arch, Kernel: dpkg.ResolveKernel(kernel.Running, packages), Packages: packages}, nil
}
