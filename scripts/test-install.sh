#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Offline tests for install.sh. A loopback python3 -m http.server serves a
# fake GitHub Releases layout; no real network is used.
#
# Usage (from the repository root or any cwd):
#   sh scripts/test-install.sh

set -eu

root=$(cd -- "$(dirname "$0")/.." && pwd)
install_sh=$root/install.sh
failures=0
passes=0

if [ ! -f "$install_sh" ]; then
	printf 'test-install: missing %s\n' "$install_sh" >&2
	exit 1
fi

say() {
	printf '%s\n' "$*"
}

pass() {
	passes=$((passes + 1))
	say "ok - $*"
}

fail() {
	failures=$((failures + 1))
	say "not ok - $*"
}

# Isolate every case in its own HOME / TMPDIR / PATH-ish dest.
work=$(mktemp -d "${TMPDIR:-/tmp}/hfai-install-test.XXXXXX")
ok_pid=
bad_pid=
# Invoked from the trap below; ShellCheck 0.10 does not always see that.
# shellcheck disable=SC2317
cleanup() {
	if [ -n "${ok_pid:-}" ]; then
		kill "$ok_pid" 2>/dev/null || true
	fi
	if [ -n "${bad_pid:-}" ]; then
		kill "$bad_pid" 2>/dev/null || true
	fi
	if [ -n "${ok_pid:-}" ]; then
		wait "$ok_pid" 2>/dev/null || true
	fi
	if [ -n "${bad_pid:-}" ]; then
		wait "$bad_pid" 2>/dev/null || true
	fi
	rm -rf "$work"
}
trap cleanup EXIT INT HUP TERM

version=0.1.0
tag=v$version
arch=amd64
os=linux
asset=hfai_${version}_${os}_${arch}.tar.gz

web=$work/www
rel=$web/releases/download/$tag
mkdir -p "$rel" "$web/releases"

# A stand-in binary that prints the same --version shape as cmd/hfai.
mkdir -p "$work/binbuild"
cat > "$work/binbuild/hfai" << 'EOF'
#!/bin/sh
if [ "${1:-}" = "--version" ] || [ "${1:-}" = "-version" ]; then
	printf 'hfai 0.1.0 (commit test, date test)\n'
	exit 0
fi
printf 'hfai test stub: unexpected arguments\n' >&2
exit 1
EOF
chmod 0755 "$work/binbuild/hfai"
# Keep the tarball layout identical to GoReleaser: binary at the archive root
# plus LICENSE, NOTICE and README.md.
: > "$work/binbuild/LICENSE"
: > "$work/binbuild/NOTICE"
printf '# HFAI\n' > "$work/binbuild/README.md"
tar -C "$work/binbuild" -czf "$rel/$asset" hfai LICENSE NOTICE README.md

sum=$(sha256sum "$rel/$asset" | awk '{print $1}')
# GoReleaser's sha256sum.txt lists every release artifact; include a dummy
# .deb line so the installer must select only the tarball it downloaded.
{
	printf '%s  %s\n' "$sum" "$asset"
	printf '%s  %s\n' "$(printf dummy | sha256sum | awk '{print $1}')" "hfai_${version}_amd64.deb"
} > "$rel/sha256sum.txt"

printf '{"tag_name":"%s"}\n' "$tag" > "$web/releases/latest"

# Also stage a "bad checksum" tree used by one case, sharing the same tarball
# bytes but a mismatched sha256sum.txt.
badweb=$work/www-bad
mkdir -p "$badweb/releases/download/$tag"
cp "$rel/$asset" "$badweb/releases/download/$tag/$asset"
printf '%s  %s\n' "$(printf 'not-the-right-bytes\n' | sha256sum | awk '{print $1}')" "$asset" \
	> "$badweb/releases/download/$tag/sha256sum.txt"
printf '{"tag_name":"%s"}\n' "$tag" > "$badweb/releases/latest"

# Pick two loopback ports (good tree and bad-checksum tree).
ports=$(python3 -c 'import socket
ports = []
for _ in range(2):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    ports.append(s.getsockname()[1])
    s.close()
print(" ".join(str(p) for p in ports))')
port_ok=${ports%% *}
port_bad=${ports##* }

# python3 -m http.server is started in the background and stopped in the trap.
python3 -m http.server --bind 127.0.0.1 "$port_ok" --directory "$web" \
	> "$work/httpd-ok.log" 2>&1 &
ok_pid=$!
python3 -m http.server --bind 127.0.0.1 "$port_bad" --directory "$badweb" \
	> "$work/httpd-bad.log" 2>&1 &
bad_pid=$!
# Wait until both listeners accept a connection.
ready=0
i=0
while [ "$i" -lt 50 ]; do
	if curl -fsS "http://127.0.0.1:$port_ok/releases/latest" >/dev/null 2>&1 \
		&& curl -fsS "http://127.0.0.1:$port_bad/releases/latest" >/dev/null 2>&1; then
		ready=1
		break
	fi
	i=$((i + 1))
	sleep 0.05
done
if [ "$ready" -ne 1 ]; then
	say "test-install: http.server failed to start"
	cat "$work/httpd-ok.log" "$work/httpd-bad.log" 2>/dev/null || true
	exit 1
fi

base_ok=http://127.0.0.1:$port_ok
base_bad=http://127.0.0.1:$port_bad

# --- 1. Successful install into HFAI_INSTALL_DIR, latest tag from /releases/latest
dest1=$work/dest-ok
mkdir -p "$dest1"
out1=$work/out-ok.txt
if HFAI_BASE_URL=$base_ok HFAI_INSTALL_DIR=$dest1 HFAI_ARCH=amd64 HFAI_OS=linux \
	sh "$install_sh" >"$out1" 2>&1; then
	if [ -x "$dest1/hfai" ] && "$dest1/hfai" --version | grep -q 'hfai 0.1.0'; then
		if grep -q 'hfai update' "$out1"; then
			pass "installs a verified tarball into HFAI_INSTALL_DIR"
		else
			fail "install succeeded but did not suggest 'hfai update'"
			cat "$out1"
		fi
	else
		fail "install reported success but $dest1/hfai is missing or wrong"
		ls -la "$dest1" || true
		cat "$out1"
	fi
else
	fail "install into HFAI_INSTALL_DIR exited non-zero"
	cat "$out1"
fi

# Pinning HFAI_VERSION should also work (no /releases/latest fetch required).
dest1b=$work/dest-pinned
mkdir -p "$dest1b"
out1b=$work/out-pinned.txt
if HFAI_BASE_URL=$base_ok HFAI_INSTALL_DIR=$dest1b HFAI_VERSION=v$version \
	HFAI_ARCH=amd64 HFAI_OS=linux \
	sh "$install_sh" >"$out1b" 2>&1 \
	&& [ -x "$dest1b/hfai" ]; then
	pass "installs a pinned HFAI_VERSION=v$version"
else
	fail "pinned HFAI_VERSION install failed"
	cat "$out1b"
fi

# --- 2. Bad checksum aborts and does not install a binary
dest2=$work/dest-bad
mkdir -p "$dest2"
# Leave a marker so we can assert the installer does not overwrite on failure.
printf 'keep-me\n' > "$dest2/unrelated"
out2=$work/out-bad.txt
if HFAI_BASE_URL=$base_bad HFAI_INSTALL_DIR=$dest2 HFAI_VERSION=v$version \
	HFAI_ARCH=amd64 HFAI_OS=linux \
	sh "$install_sh" >"$out2" 2>&1; then
	fail "bad checksum was accepted"
	cat "$out2"
else
	if [ -e "$dest2/hfai" ]; then
		fail "bad checksum aborted but still left $dest2/hfai"
		ls -la "$dest2"
		cat "$out2"
	elif ! grep -qi 'checksum' "$out2"; then
		fail "bad checksum aborted without mentioning a checksum mismatch"
		cat "$out2"
	elif [ ! -f "$dest2/unrelated" ]; then
		fail "bad checksum abort disturbed unrelated files in the dest dir"
	else
		pass "bad checksum aborts and does not install a binary"
	fi
fi

# --- 3. Unsupported architecture aborts before installing
dest3=$work/dest-arch
mkdir -p "$dest3"
out3=$work/out-arch.txt
if HFAI_BASE_URL=$base_ok HFAI_INSTALL_DIR=$dest3 HFAI_VERSION=v$version \
	HFAI_ARCH=ppc64le HFAI_OS=linux \
	sh "$install_sh" >"$out3" 2>&1; then
	fail "unsupported architecture was accepted"
	cat "$out3"
else
	if [ -e "$dest3/hfai" ]; then
		fail "unsupported architecture aborted but still installed a binary"
	elif ! grep -qi 'unsupported architecture' "$out3"; then
		fail "unsupported architecture error message was unclear"
		cat "$out3"
	else
		pass "unsupported architecture aborts with a clear message"
	fi
fi

# --- 4. Fallback to ~/.local/bin when /usr/local/bin is not writable
# This user is unprivileged, so /usr/local/bin is not writable. Leave
# HFAI_INSTALL_DIR unset, point HOME at a temp tree, and strip ~/.local/bin
# from PATH so the installer must warn about it.
dest4home=$work/home-fallback
mkdir -p "$dest4home"
out4=$work/out-fallback.txt
# Guard: if this environment can write /usr/local/bin the fallback would not
# trigger; skip with a visible reason rather than a false failure.
if [ -w /usr/local/bin ]; then
	say "skip - fallback to ~/.local/bin (this environment can write /usr/local/bin)"
else
	# A PATH without the eventual dest, so the script should print the warning.
	if HOME=$dest4home PATH=/usr/bin:/bin HFAI_BASE_URL=$base_ok \
		HFAI_VERSION=v$version HFAI_ARCH=amd64 HFAI_OS=linux \
		sh "$install_sh" >"$out4" 2>&1 \
		&& [ -x "$dest4home/.local/bin/hfai" ] \
		&& "$dest4home/.local/bin/hfai" --version | grep -q 'hfai 0.1.0' \
		&& grep -q 'not in your PATH' "$out4"; then
		pass "falls back to ~/.local/bin and warns when it is not in PATH"
	else
		fail "fallback to ~/.local/bin did not behave as expected"
		ls -laR "$dest4home" || true
		cat "$out4"
	fi
fi

# --- Extra: a truncated script must not install anything
dest5=$work/dest-trunc
mkdir -p "$dest5"
# Drop the final invocation line so the file parses (helpers + function)
# but never runs hfai_install.
trunc=$work/install.truncated.sh
sed '$d' "$install_sh" > "$trunc"
out5=$work/out-trunc.txt
if HFAI_BASE_URL=$base_ok HFAI_INSTALL_DIR=$dest5 HFAI_VERSION=v$version \
	sh "$trunc" >"$out5" 2>&1; then
	if [ -e "$dest5/hfai" ]; then
		fail "truncated install.sh installed a binary"
	else
		# Exiting 0 without doing work is acceptable: the call is missing.
		pass "truncated install.sh does not install a binary"
	fi
else
	# A syntax-level failure is also acceptable (e.g. if a later edit
	# leaves an unclosed function when the last line is removed).
	if [ -e "$dest5/hfai" ]; then
		fail "truncated install.sh failed but still installed a binary"
	else
		pass "truncated install.sh does not install a binary"
	fi
fi

# --- shellcheck, when available
if command -v shellcheck >/dev/null 2>&1; then
	if shellcheck -s sh "$install_sh" "$root/scripts/test-install.sh"; then
		pass "shellcheck is clean"
	else
		fail "shellcheck reported issues"
	fi
else
	say "skip - shellcheck not installed"
fi

say ""
say "passed: $passes  failed: $failures"
if [ "$failures" -ne 0 ]; then
	exit 1
fi
exit 0
