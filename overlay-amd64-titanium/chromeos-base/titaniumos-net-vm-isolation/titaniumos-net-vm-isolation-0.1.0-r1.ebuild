# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the MIT License.

EAPI=7

DESCRIPTION="TitaniumOS nftables egress firewall, Wi-Fi MAC randomization, and hardened crosvm VM defaults"
HOMEPAGE="https://titaniumos.org/features"
LICENSE="MIT"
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
MIT License

Copyright (c) 2026 Andrew D. Paolucci

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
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
