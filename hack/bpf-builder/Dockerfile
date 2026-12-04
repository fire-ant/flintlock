# The toolchain that generates the eBPF objects of
# infrastructure/network/microvmlink. The versions are pinned so that the
# objects are the same on every machine, which `make check-generated` checks.
FROM golang:1.26.11@sha256:dd1390438221f8eeb6ac8d2c298a22a55a7212a09d2e66bee100f6103e036d62

# Install from the Debian snapshot that the base image was built from, so
# that the pinned versions stay available after Debian point releases.
ARG DEBIAN_SNAPSHOT=20261123T000000Z
RUN printf '%s\n' \
		"Types: deb" \
		"URIs: http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}" \
		"Suites: trixie trixie-updates" \
		"Components: main" \
		"Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp" \
		"" \
		"Types: deb" \
		"URIs: http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}" \
		"Suites: trixie-security" \
		"Components: main" \
		"Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp" \
		> /etc/apt/sources.list.d/debian.sources \
	&& apt-get -o Acquire::Check-Valid-Until=false update \
	&& apt-get install -y --no-install-recommends \
		clang-19=1:19.1.7-3+b1 \
		llvm-19=1:19.1.7-3+b1 \
		libbpf-dev=1:1.5.0-3 \
		linux-libc-dev=6.12.118-1 \
	&& ln -s /usr/bin/clang-19 /usr/local/bin/clang \
	&& ln -s /usr/bin/llvm-strip-19 /usr/local/bin/llvm-strip \
	&& apt-get clean
