#!/usr/bin/env bash
# Regenerate the Go bindings and objects of the eBPF programs of
# infrastructure/network/chaindrive, for little- and big-endian targets.
#
# Needs clang, llvm and the libbpf and Linux UAPI headers (Debian packages
# clang, llvm, libbpf-dev and linux-libc-dev).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# The UAPI headers include <asm/types.h>, which Debian-based systems keep in
# a directory for the architecture.
BPF_INCLUDE="/usr/include"
if command -v gcc >/dev/null 2>&1 && [ -d "/usr/include/$(gcc -dumpmachine)" ]; then
	BPF_INCLUDE="/usr/include/$(gcc -dumpmachine)"
fi

# bpf2go runs at the version of github.com/cilium/ebpf in go.mod, so the
# bindings match the library that loads them.
cd "${REPO_ROOT}/infrastructure/network/chaindrive"
go run github.com/cilium/ebpf/cmd/bpf2go \
	-go-package chaindrive \
	-target bpfel,bpfeb \
	-type lpm_key -type rule -type flow_key -type counter_values \
	-type masq_settings -type nat_out_key -type nat_in_key -type nat_target -type drop_event -type limit_settings -type learned_key -type learned_value -type forward_in_key -type forward_target -type forward_out_key -type claim_event \
	-cc clang \
	-cflags "-O2 -g -Wall -Werror -I${BPF_INCLUDE}" \
	linkbpf bpf/link.c

# The filter of the uplinks of the host, an object of its own, so that it changes without the
# programs of the links.
go run github.com/cilium/ebpf/cmd/bpf2go \
	-go-package chaindrive \
	-target bpfel,bpfeb \
	-type filter_key -type filter_settings -type syn_source -type syn_destination -type filter_counters \
	-cc clang \
	-cflags "-O2 -g -Wall -Werror -I${BPF_INCLUDE}" \
	filterbpf bpf/filter.c
