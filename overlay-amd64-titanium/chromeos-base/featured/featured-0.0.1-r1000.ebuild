# Copyright 2021 The ChromiumOS Authors
# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the GNU General Public License v2

EAPI=7
CROS_WORKON_COMMIT="a505d1d079f005ce33aace963bbd4ee99d5fe618"
CROS_WORKON_TREE=("f4339ee193758f80b4929a2b744f2265610f17c1" "b8033e453c7d9518619e90fb100d7d90d7b4026d" "53edd58149c35a812f307d032efe3833e35ffeaa" "f91b6afd5f2ae04ee9a2c19109a3a4a36f7659e6" "f1274261865f3f5298dca1e975fc46cd8f3c82e4")
CROS_WORKON_INCREMENTAL_BUILD="1"
CROS_WORKON_PROJECT="chromiumos/platform2"
CROS_WORKON_LOCALNAME="platform2"
CROS_WORKON_OUTOFTREE_BUILD=1
# TODO(crbug.com/809389): Avoid directly including headers from other packages.
CROS_WORKON_SUBTREE="common-mk featured libhwsec-foundation .gn system_api"

PLATFORM_SUBDIR="featured"

PYTHON_COMPAT=( python3_11 )
inherit cros-workon platform cros-protobuf python-any-r1

DESCRIPTION="TitaniumOS library-only featured override (libfeatures ABI without Finch daemon)"
HOMEPAGE="https://chromium.googlesource.com/chromiumos/platform2/+/HEAD/featured/"
LICENSE="BSD-Google"
KEYWORDS="*"
IUSE="test"

COMMON_DEPEND="
	chromeos-base/libhwsec-foundation:=
	chromeos-base/session_manager-client:=
	dev-libs/openssl:=
"

RDEPEND="${COMMON_DEPEND}"

DEPEND="
	${COMMON_DEPEND}
	chromeos-base/system_api:=
	sys-apps/dbus:="

BDEPEND="
	chromeos-base/chromeos-dbus-bindings
	$(python_gen_any_dep '
		dev-python/jinja2[${PYTHON_USEDEP}]
	')
"

pkg_setup() {
	cros-workon_pkg_setup
	python-any-r1_pkg_setup
}

src_install() {
	platform_src_install

	# TitaniumOS: strip /sbin/featured daemon, DBus activation, Upstart jobs,
	# tmpfiles, and /etc/featured/platform-features.json so zero Finch daemon
	# runs on rootfs while preserving libfeatures.so/libfeatures_c.so C++ ABI.
	insinto "/usr/$(get_libdir)/pkgconfig"
	dolib.so "${OUT}/lib/libfeatures.so"
	dolib.so "${OUT}/lib/libfeatures_c.so"
	local v="$(libchrome_ver)"
	./platform2_preinstall.sh "${OUT}" "${v}"
	doins "${OUT}/lib/libfeatures.pc"
	doins "${OUT}/lib/libfeatures_c.pc"

	insinto "/usr/include/featured"
	doins feature_export.h
	doins c_feature_library.h
	doins feature_library.h
	doins c_fake_feature_library.h
	doins fake_platform_features.h
	doins "${OUT}"/gen/featured/early_boot_state_checks.h

	# Test libraries.
	into /build
	dolib.so "${OUT}/lib/libfake_platform_features.so"
	dolib.so "${OUT}/lib/libc_fake_feature_library.so"
}

platform_pkg_test() {
	platform_test "run" "${OUT}/feature_library_test"
	platform_test "run" "${OUT}/service_test"
	platform_test "run" "${OUT}/store_impl_test"
}
