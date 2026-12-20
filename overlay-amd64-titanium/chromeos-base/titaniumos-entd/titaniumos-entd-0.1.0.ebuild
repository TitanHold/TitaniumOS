# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the MIT License.

EAPI=7

DESCRIPTION="Pure-Rust sovereign enterprise policy, PQC envelope verifier, and static Tier A fetcher stub for TitaniumOS"
HOMEPAGE="https://titaniumos.org"
SRC_URI=""
LICENSE="MIT"
SLOT="0"
KEYWORDS="amd64"

RDEPEND="
	chromeos-base/minijail
"

S="${WORKDIR}"

src_install() {
	insinto /etc/init
	doins "${FILESDIR}/titanium-entd.conf"

	insinto /usr/share/policy
	doins "${FILESDIR}/titanium-entd-seccomp.policy"

	dodoc "${FILESDIR}/README.md"
}
