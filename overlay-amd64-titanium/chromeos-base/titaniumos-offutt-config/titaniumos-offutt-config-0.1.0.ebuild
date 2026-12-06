# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the MIT License.

EAPI=7

DESCRIPTION="Offutt update_engine redirect and pinned verification key configuration"
HOMEPAGE="https://titaniumos.org/offutt"
LICENSE="MIT"
SLOT="0"
KEYWORDS="amd64"

RDEPEND="chromeos-base/update_engine"

S="${WORKDIR}"

src_install() {
	insinto /etc
	doins "${FILESDIR}/update_engine.conf"

	insinto /usr/share/titaniumos
	doins "${FILESDIR}/lsb-release.template"

	# Install provisioned Offutt public verification keys into /usr/share/update_engine
	keepdir /usr/share/update_engine
	insinto /usr/share/update_engine
	if [[ -f "${FILESDIR}/update-payload-key.pub.pem" ]]; then
		doins "${FILESDIR}/update-payload-key.pub.pem"
	fi
	if [[ -f "${FILESDIR}/offutt-ed25519.pub" ]]; then
		doins "${FILESDIR}/offutt-ed25519.pub"
	fi
	if [[ -f "${FILESDIR}/offutt-mldsa87.pub" ]]; then
		doins "${FILESDIR}/offutt-mldsa87.pub"
	fi
}
