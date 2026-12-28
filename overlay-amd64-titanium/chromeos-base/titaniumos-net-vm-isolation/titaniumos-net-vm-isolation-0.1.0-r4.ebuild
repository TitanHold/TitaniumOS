# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the Apache-2.0 License.

EAPI=7

DESCRIPTION="TitaniumOS nftables egress firewall, Wi-Fi MAC randomization, and hardened crosvm VM defaults"
HOMEPAGE="https://titaniumos.org/features"
LICENSE="Apache-2.0"
SLOT="0"
KEYWORDS="amd64"
IUSE="+crosvm_strict_isolation"

RDEPEND="
	net-firewall/nftables
	chromeos-base/shill
	sys-apps/iproute2
	sys-apps/upstart
	crosvm_strict_isolation? ( chromeos-base/crosvm )
"

S="${WORKDIR}"

src_unpack() {
	cat <<'EOF' > "${WORKDIR}/LICENSE" || die
Copyright (c) 2026 Andrew D. Paolucci

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
EOF
}

src_install() {
	insinto /etc/nftables
	doins "${FILESDIR}/titaniumos-firewall.nft"

	insinto /etc/init
	doins "${FILESDIR}/titaniumos-net-hardening.conf"

	dosbin "${FILESDIR}/randomize-mac.sh"

	if use crosvm_strict_isolation; then
		insinto /etc/titaniumos
		doins "${FILESDIR}/vm-hardening.json"

		insinto /usr/share/policy
		doins "${FILESDIR}/crosvm-seccomp-strict.policy"
	fi
}
