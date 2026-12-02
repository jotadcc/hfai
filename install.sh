#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Official installer for HFAI. Linux amd64/arm64 only.
#
#   curl -fsSL https://raw.githubusercontent.com/jotadcc/hfai/main/install.sh | sh
#
# Optional environment variables:
#   HFAI_VERSION       Release tag to install (e.g. v0.1.0). Default: latest.
#   HFAI_INSTALL_DIR   Destination directory. Default: /usr/local/bin when
#                      root, otherwise ~/.local/bin.
#   HFAI_NO_MODIFY_PATH  If set, do not edit shell startup files.
# If needed, the installer adds PATH to a shell rc file under HOME.
#
# This script never invokes sudo. If /usr/local/bin is the destination and
# is not writable, it explains how to re-run with sudo or set
# HFAI_INSTALL_DIR.
#
# Test-only variables (used by scripts/test-install.sh, not needed by users):
#   HFAI_BASE_URL  Fake GitHub-releases root served over HTTP.
#   HFAI_OS        Override for $(uname -s).
#   HFAI_ARCH      Override for $(uname -m).
#
# Release artifact contract (see docs/release.md and .goreleaser.yaml):
#   https://github.com/jotadcc/hfai/releases/download/vX.Y.Z/hfai_X.Y.Z_linux_<arch>.tar.gz
#   https://github.com/jotadcc/hfai/releases/download/vX.Y.Z/sha256sum.txt
#
# The install work lives in hfai_install, which is invoked only at the end
# of this file, so a truncated download is a syntax error or a no-op
# instead of a partial install.

set -eu

hfai_err() {
	printf 'hfai-install: %s\n' "$*" >&2
	exit 1
}

hfai_info() {
	printf '%s\n' "$*"
}

hfai_have() {
	command -v "$1" >/dev/null 2>&1
}

# $1=url $2=dest
hfai_download() {
	_url=$1
	_dest=$2
	_ua=hfai-install
	case $_url in
	https://*)
		_curl_proto='=https'
		_wget_https=1
		;;
	http://*)
		# Allowed only so tests can serve fixtures over loopback HTTP.
		_curl_proto='=http,https'
		_wget_https=0
		;;
	*)
		hfai_err "refusing to download from unsupported URL scheme"
		;;
	esac

	if hfai_have curl; then
		# -L follows the GitHub release redirect to the object store.
		curl -fsSL --proto "$_curl_proto" -A "$_ua" -o "$_dest" "$_url" \
			|| hfai_err "failed to download $_url"
	elif hfai_have wget; then
		if [ "$_wget_https" -eq 1 ]; then
			wget -q --https-only --user-agent="$_ua" -O "$_dest" "$_url" \
				|| hfai_err "failed to download $_url"
		else
			wget -q --user-agent="$_ua" -O "$_dest" "$_url" \
				|| hfai_err "failed to download $_url"
		fi
	else
		hfai_err "need curl or wget to download releases"
	fi

	if [ ! -s "$_dest" ]; then
		hfai_err "download of $_url was empty"
	fi
}

# $1=checksums-file $2=asset-name  — writes sha256sum.one in the same directory
hfai_extract_checksum() {
	_sums=$1
	_asset=$2
	_one=$(dirname "$_sums")/sha256sum.one
	awk -v f="$_asset" '
		NF >= 2 {
			name = $2
			sub(/^\*/, "", name)
			if (name == f) { print; found = 1 }
		}
		END { exit found ? 0 : 1 }
	' "$_sums" > "$_one" || hfai_err "sha256sum.txt does not list $_asset"
}

hfai_verify_checksum() {
	_dir=$1
	if hfai_have sha256sum; then
		(cd "$_dir" && sha256sum -c sha256sum.one)
	elif hfai_have shasum; then
		(cd "$_dir" && shasum -a 256 -c sha256sum.one)
	else
		hfai_err "need sha256sum or shasum to verify the download"
	fi || hfai_err "checksum mismatch for the downloaded archive; aborting"
}

hfai_find_binary() {
	_extract=$1
	if [ -f "$_extract/hfai" ]; then
		printf '%s\n' "$_extract/hfai"
		return 0
	fi
	for _cand in "$_extract"/*/hfai; do
		if [ -f "$_cand" ]; then
			printf '%s\n' "$_cand"
			return 0
		fi
	done
	return 1
}


# Reject archives that unpack outside the extract directory.
hfai_assert_safe_tar() {
	_archive=$1
	_list=${_archive}.list
	tar -tzf "$_archive" > "$_list" || hfai_err "cannot list the contents of the archive"
	awk '
		$0 ~ /^\// { print "absolute path: " $0; bad = 1 }
		$0 ~ /(^|\/)\.\.(\/|$)/ { print "path traversal: " $0; bad = 1 }
		END { exit bad ? 1 : 0 }
	' "$_list" || hfai_err "refusing to install: the archive contains an unsafe path"
}

hfai_install() {
	os=${HFAI_OS:-$(uname -s)}
	case $os in
	Linux|linux)
		os=linux
		;;
	*)
		hfai_err "unsupported operating system '$os' (Linux only)"
		;;
	esac

	machine=${HFAI_ARCH:-$(uname -m)}
	case $machine in
	x86_64|amd64)
		arch=amd64
		;;
	aarch64|arm64)
		arch=arm64
		;;
	*)
		hfai_err "unsupported architecture '$machine' (supported: amd64, arm64)"
		;;
	esac

	if [ -n "${HFAI_INSTALL_DIR:-}" ]; then
		dest=$HFAI_INSTALL_DIR
		dest_was_default=0
	elif [ "$(id -u)" -eq 0 ]; then
		dest=/usr/local/bin
		dest_was_default=1
	else
		if [ -z "${HOME:-}" ]; then
			hfai_err "HOME is unset; set HFAI_INSTALL_DIR to choose an install path"
		fi
		dest=$HOME/.local/bin
		dest_was_default=1
	fi

	repo=jotadcc/hfai
	if [ -n "${HFAI_BASE_URL:-}" ]; then
		base=${HFAI_BASE_URL%/}
		latest_url=$base/releases/latest
		download_root=$base/releases/download
	else
		latest_url=https://api.github.com/repos/$repo/releases/latest
		download_root=https://github.com/$repo/releases/download
	fi

	tmp=$(mktemp -d "${TMPDIR:-/tmp}/hfai-install.XXXXXX")
	trap 'rm -rf "$tmp"' EXIT INT HUP TERM

	if [ -n "${HFAI_VERSION:-}" ]; then
		tag=$HFAI_VERSION
	else
		hfai_info "Looking up the latest hfai release..."
		hfai_download "$latest_url" "$tmp/latest"
		# GitHub API JSON, or a test fixture that is either JSON or a bare tag.
		tag=$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$tmp/latest" | sed -n '1p')
		if [ -z "$tag" ]; then
			tag=$(tr -d ' \t\r\n' < "$tmp/latest")
		fi
		if [ -z "$tag" ]; then
			hfai_err "could not determine the latest release tag from $latest_url"
		fi
	fi

	# GitHub tags are vX.Y.Z; GoReleaser asset names use the version without the v.
	case $tag in
	v*)
		version=${tag#v}
		;;
	*)
		version=$tag
		tag=v$version
		;;
	esac

	case $version in
	*[!A-Za-z0-9._-]*)
		hfai_err "invalid version '$version'"
		;;
	esac
	case $version in
	[0-9]*.[0-9]*.[0-9]*)
		;;
	*)
		hfai_err "invalid version '$version' (expected X.Y.Z, optionally prefixed with v)"
		;;
	esac

	asset=hfai_${version}_${os}_${arch}.tar.gz
	checksums=sha256sum.txt
	archive_url=$download_root/$tag/$asset
	checksums_url=$download_root/$tag/$checksums

	hfai_info "Downloading hfai $version for $os/$arch..."
	hfai_download "$archive_url" "$tmp/$asset"
	hfai_download "$checksums_url" "$tmp/$checksums"

	hfai_extract_checksum "$tmp/$checksums" "$asset"
	hfai_verify_checksum "$tmp"

	hfai_assert_safe_tar "$tmp/$asset"
	mkdir -p "$tmp/extract"
	tar -xzf "$tmp/$asset" -C "$tmp/extract"

	bin=$(hfai_find_binary "$tmp/extract") || hfai_err "$asset does not contain an hfai binary"
	chmod 0755 "$bin"

	if [ ! -d "$dest" ]; then
		mkdir -p "$dest" || hfai_err "cannot create install directory $dest"
	fi
	if [ ! -w "$dest" ]; then
		if [ "$dest_was_default" -eq 1 ] && [ "$dest" = /usr/local/bin ]; then
			hfai_err "cannot write to $dest. Re-run as root (for example: curl -fsSL https://raw.githubusercontent.com/jotadcc/hfai/main/install.sh | sudo sh), or set HFAI_INSTALL_DIR to a writable directory"
		fi
		hfai_err "cannot write to $dest; set HFAI_INSTALL_DIR to a writable directory"
	fi

	# Atomic replace so a failed install cannot leave a half-written binary.
	install_tmp=$dest/hfai.install.$$
	trap 'rm -rf "$tmp"; rm -f "$install_tmp"' EXIT INT HUP TERM
	cp "$bin" "$install_tmp"
	chmod 0755 "$install_tmp"
	mv -f "$install_tmp" "$dest/hfai"
	trap 'rm -rf "$tmp"' EXIT INT HUP TERM

	hfai_info "Installed hfai $version to $dest/hfai"

	if [ -x "$dest/hfai" ]; then
		# The real binary prints "hfai <version> (commit ..., date ...)".
		# A missing or unexpected --version is not fatal after a verified install.
		"$dest/hfai" --version || true
	fi

	in_path=0
	case ":$PATH:" in
	*":$dest:"*)
		in_path=1
		;;
	esac

	if [ "$in_path" -eq 0 ]; then
		if [ -n "${HOME:-}" ] && [ "$dest" = "$HOME/.local/bin" ]; then
			# Literal variables are evaluated by the user's shell.
			# shellcheck disable=SC2016
			export_line='export PATH="$HOME/.local/bin:$PATH"'
		else
			# Escape shell expansions in custom paths before writing a double-quoted value.
			escaped_dest=$(printf '%s' "$dest" | sed 's/[\\"`$]/\\&/g')
			export_line="export PATH=\"$escaped_dest:\$PATH\""
		fi
		path_note=manual
		if [ -z "${HFAI_NO_MODIFY_PATH+x}" ] && [ -n "${HOME:-}" ]; then
			case ${SHELL:-} in
			*/bash|bash) rc=$HOME/.bashrc ;;
			*/zsh|zsh) rc=$HOME/.zshrc ;;
			*) rc=$HOME/.profile ;;
			esac
			if [ -L "$rc" ]; then
				path_note=manual
			elif [ -f "$rc" ] && grep -Fqx "$export_line" "$rc"; then
				path_note=present
			elif [ -f "$rc" ] && grep -Fqx '# added by hfai' "$rc"; then
				if printf '\n%s\n' "$export_line" >> "$rc"; then
					path_note=added
				fi
			elif printf '\n%s\n%s\n' '# added by hfai' "$export_line" >> "$rc"; then
				path_note=added
			fi
		fi
	fi

	hfai_info ""
	hfai_info "✅ hfai $version installed!"
	hfai_info "👉 Now run:"
	hfai_info "     hfai update"
	hfai_info "     hfai"
	if [ "$in_path" -eq 0 ]; then
		hfai_info ""
		case $path_note in
		added) hfai_info "Added PATH to $rc. Open a new terminal or run:" ;;
		present) hfai_info "PATH is already configured in $rc. Open a new terminal or run:" ;;
		esac
		hfai_info "  $export_line"
	fi
}

hfai_install
