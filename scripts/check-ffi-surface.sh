#!/usr/bin/env bash
# Fails when the exported surface differs from scripts/ffi-surface.txt: the binding's FFI
# symbols and public types, and every `public` declaration of the TwoMLSPQ wrapper.
# `--update` rewrites the checked-in list after an intended change.
set -euo pipefail
cd "$(dirname "$0")/.."
# A fixed collation, so the sorted list matches on every machine.
export LC_ALL=C

binding=Sources/TwoMLSPQBinding/two_mls_pq.swift
expected=scripts/ffi-surface.txt

surface() {
	echo "## FFI symbols"
	grep -oE 'uniffi_two_mls_pq_checksum_(func|method|constructor)_[A-Za-z0-9_]+' "$binding" | sort -u
	echo "## Binding types"
	grep -E '^(public|open) (struct|enum|class|protocol) ' "$binding" |
		sed -E 's/^(public|open) (struct|enum|class|protocol) ([A-Za-z0-9_]+).*/\2 \3/' |
		grep -v '^struct FfiConverter' | sort -u
	echo "## Wrapper declarations"
	grep -rEH '(^|[[:space:]])(public|open)[[:space:]]' Sources/TwoMLSPQ --include='*.swift' |
		grep -Ev '^[^:]*:[[:space:]]*//' |
		sed -E 's/[[:space:]]*\{?[[:space:]]*$//; s/^([^:]+):[[:space:]]*/\1: /' | sort
}

if [[ ${1:-} == "--update" ]]; then
	surface >"$expected"
	exit 0
fi

if ! diff -u "$expected" <(surface); then
	echo "The exported surface changed. If that is intended, run scripts/check-ffi-surface.sh --update." >&2
	exit 1
fi
