# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the MIT License.

EAPI=7

DESCRIPTION="TitaniumOS kernel sysctls, modprobe blacklists, USBGuard rules, NTS chrony, and boot enforcement"
HOMEPAGE="https://titaniumos.org/features"
LICENSE="MIT"
SLOT="0"
KEYWORDS="amd64"
IUSE="+usbguard"

RDEPEND="
	net-misc/chrony
	sys-apps/kmod
	sys-apps/upstart
	sys-process/procps
	usbguard? ( sys-apps/usbguard )
"

S="${WORKDIR}"

src_install() {
	insinto /etc/sysctl.d
	doins "${FILESDIR}/99-titaniumos-kspp.conf"

	insinto /etc/modprobe.d
	doins "${FILESDIR}/titaniumos-blacklist.conf"

	insinto /etc/init
	doins "${FILESDIR}/titaniumos-hardening.conf"

	insinto /etc/chrony
	newins "${FILESDIR}/chrony-nts.conf" chrony.conf

	if use usbguard; then
		insinto /etc/usbguard
		newins "${FILESDIR}/usbguard-rules.conf" rules.conf
	fi
}
