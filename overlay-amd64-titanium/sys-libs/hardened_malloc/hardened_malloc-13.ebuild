# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the MIT License.

EAPI=7

inherit toolchain-funcs

DESCRIPTION="GrapheneOS hardened_malloc allocator for TitaniumOS system daemons and sandboxed tools"
HOMEPAGE="https://github.com/GrapheneOS/hardened_malloc"
LICENSE="MIT"
SLOT="0"
KEYWORDS="amd64"
IUSE="light"

S="${WORKDIR}/hardened_malloc-${PV}"

src_compile() {
	tc-export CC CXX AR
	local variant="default"
	use light && variant="light"

	emake \
		VARIANT="${variant}" \
		CONFIG_NATIVE=false \
		CONFIG_WERROR=false \
		CONFIG_SEAL_METADATA=true
}

src_install() {
	dolib.so "out/libhardened_malloc.so"
	dobin "${FILESDIR}/with-hardened-malloc"

	insinto /etc/titaniumos
	newins "${FILESDIR}/hardened-malloc-daemons.list" hardened-malloc-daemons.list
}
