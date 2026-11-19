package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/jotadcc/hfai/internal/inventory"
)

// Build with: go build -ldflags "-X main.version=VERSION -X main.commit=COMMIT -X main.date=DATE" ./cmd/hfai
var version = "dev"
var commit = "unknown"
var date = "unknown"
var collect = inventory.Collect

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
func usage(w io.Writer) {
	fmt.Fprintln(w, "Usage: hfai [scan|share] [flags]\n\nCommands:\n  scan       assess this host (default)\n  share      create a share card\n\nFlags:\n  --recent DURATION  filter by a positive number of days or hours (e.g. 7d)\n  --version, -version  print version information\n  --help, -h  show this help")
}

var recentPattern = regexp.MustCompile(`^[0-9]+[dh]$`)

func run(args []string, stdout, stderr io.Writer) int {
	command := "scan"
	seenCommand := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--help" || arg == "-h":
			usage(stdout)
			return 0
		case arg == "--version" || arg == "-version":
			fmt.Fprintf(stdout, "hfai %s (commit %s, date %s)\n", version, commit, date)
			return 0
		case arg == "scan" || arg == "share":
			if seenCommand || i != 0 {
				usage(stderr)
				return 1
			}
			command = arg
			seenCommand = true
		case arg == "--recent" || strings.HasPrefix(arg, "--recent="):
			if command == "share" {
				usage(stderr)
				return 1
			}
			v := strings.TrimPrefix(arg, "--recent=")
			if arg == "--recent" {
				if i+1 == len(args) {
					usage(stderr)
					return 1
				}
				i++
				v = args[i]
			}
			if !recentPattern.MatchString(v) {
				usage(stderr)
				return 1
			}
			n, err := strconv.ParseUint(v[:len(v)-1], 10, 64)
			if err != nil || n == 0 {
				usage(stderr)
				return 1
			}
		default:
			usage(stderr)
			return 1
		}
	}
	if command == "share" {
		fmt.Fprintln(stderr, "share is not implemented yet")
		return 4
	}
	return scan(stderr)
}
func scan(stderr io.Writer) int {
	if _, err := collect(context.Background(), inventory.Dependencies{}); err != nil {
		fmt.Fprintf(stderr, "system/inventory detection failed: %v\n", err)
		return 2
	}
	fmt.Fprintln(stderr, "scan is not implemented yet")
	return 4
}
