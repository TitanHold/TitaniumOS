# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the MIT License.

EAPI=7

inherit cros-constants flag-o-matic multilib toolchain-funcs

DESCRIPTION="GrapheneOS hardened_malloc allocator for TitaniumOS system daemons and sandboxed tools"
HOMEPAGE="https://github.com/GrapheneOS/hardened_malloc"
SRC_URI=""
LICENSE="MIT"
SLOT="0"
KEYWORDS="amd64"
IUSE="light"

S="${WORKDIR}/${P}"

src_unpack() {
	local src_dir="${CHROOT_SOURCE_ROOT}/src/third_party/hardened_malloc"
	if [[ ! -d "${src_dir}" ]]; then
		die "Missing hardened_malloc source checkout at ${src_dir}"
	fi
	mkdir -p "${S}" || die
	tar --exclude=".git" -C "${src_dir}" -cf - . | tar -C "${S}" -xf - || die
}

src_compile() {
	tc-export CC CXX AR
	cros_enable_cxx_exceptions
	append-cxxflags -fexceptions
	local variant="default"
	use light && variant="light"

	emake \
		VARIANT="${variant}" \
		CONFIG_NATIVE=false \
		CONFIG_WERROR=false \
		CONFIG_SEAL_METADATA=true \
		LDLIBS="-lc++"
}

src_install() {
	if use light; then
		dolib.so "out-light/libhardened_malloc-light.so"
		dosym libhardened_malloc-light.so "/usr/$(get_libdir)/libhardened_malloc.so"
	else
		dolib.so "out/libhardened_malloc.so"
	fi
	dobin "${FILESDIR}/with-hardened-malloc"

	insinto /etc/titaniumos
	newins "${FILESDIR}/hardened-malloc-daemons.list" hardened-malloc-daemons.list
}
