# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the MIT License.

EAPI=7

DESCRIPTION="Vanadium-style hardened Chromium managed policies and flags for TitaniumOS"
HOMEPAGE="https://titaniumos.org/features"
LICENSE="MIT"
SLOT="0"
KEYWORDS="amd64"

RDEPEND="chromeos-base/chromeos-chrome"

S="${WORKDIR}"

src_install() {
	insinto /etc/chromium/policies/managed
	doins "${FILESDIR}/titaniumos-hardening.json"

	insinto /etc
	doins "${FILESDIR}/chrome_dev.conf"
}
