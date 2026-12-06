# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the MIT License.

EAPI=7

DESCRIPTION="TitaniumOS virtual OS target extending amd64-generic"
HOMEPAGE="https://titaniumos.org"
LICENSE="metapackage"
SLOT="0"
KEYWORDS="amd64"

RDEPEND="
	virtual/target-chromium-os
	chromeos-base/titaniumos-base
	net-firewall/nftables
	sys-apps/flashrom
"
