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

src_prepare() {
	eapply "${FILESDIR}/0001-glibc-libc-allocator-aliases.patch"
	eapply_user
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
		CONFIG_SEAL_METADATA=false \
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

	insinto /etc/init
	local svc
	while IFS= read -r svc || [[ -n "${svc}" ]]; do
		case "${svc}" in
			""|\#*) continue ;;
			# cras.override and usbguard.override are installed by chromeos-base/titaniumos-hardening
			# with merged pre-start / start-on stanzas to avoid Portage collision-protect failures.
			cras|usbguard) continue ;;
		esac
		cat <<'EOF' > "${T}/${svc}.override" || die
# TitaniumOS: preload GrapheneOS hardened_malloc
env LD_PRELOAD=/usr/lib64/libhardened_malloc.so
EOF
		case "${svc}" in
			shill|cros-disks|chronyd)
				# Ensure RLIMIT_AS does not block hardened_malloc's PROT_NONE guard arenas.
				echo "limit as unlimited unlimited" >> "${T}/${svc}.override" || die
				;;
		esac
		doins "${T}/${svc}.override"
	done < "${FILESDIR}/hardened-malloc-daemons.list"
}
