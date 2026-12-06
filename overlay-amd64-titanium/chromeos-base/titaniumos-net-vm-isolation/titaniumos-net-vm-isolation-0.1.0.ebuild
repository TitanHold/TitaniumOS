# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the MIT License.

EAPI=7

DESCRIPTION="TitaniumOS nftables egress firewall, Wi-Fi MAC randomization, and hardened crosvm VM defaults"
HOMEPAGE="https://titaniumos.org/features"
LICENSE="MIT"
SLOT="0"
KEYWORDS="amd64"

RDEPEND="
	chromeos-base/crosvm
	net-firewall/nftables
	net-wireless/shill
	sys-apps/iproute2
	sys-apps/upstart
"

S="${WORKDIR}"

src_install() {
	insinto /etc/nftables
	doins "${FILESDIR}/titaniumos-firewall.nft"

	insinto /etc/init
	doins "${FILESDIR}/titaniumos-net-hardening.conf"

	dosbin "${FILESDIR}/randomize-mac.sh"

	insinto /etc/titaniumos
	doins "${FILESDIR}/vm-hardening.json"

	insinto /usr/share/policy
	doins "${FILESDIR}/crosvm-seccomp-strict.policy"
}
