# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the MIT License.

EAPI=7

DESCRIPTION="TitaniumOS kernel sysctls, modprobe blacklists, and boot-time hardening enforcement"
HOMEPAGE="https://titaniumos.org/features"
LICENSE="MIT"
SLOT="0"
KEYWORDS="amd64"

RDEPEND="
	sys-apps/kmod
	sys-apps/upstart
	sys-process/procps
"

S="${WORKDIR}"

src_install() {
	insinto /etc/sysctl.d
	doins "${FILESDIR}/99-titaniumos-kspp.conf"

	insinto /etc/modprobe.d
	doins "${FILESDIR}/titaniumos-blacklist.conf"

	insinto /etc/init
	doins "${FILESDIR}/titaniumos-hardening.conf"
}
