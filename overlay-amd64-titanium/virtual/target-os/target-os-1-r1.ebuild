# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the MIT License.

EAPI=7

DESCRIPTION="TitaniumOS virtual OS target extending amd64-generic"
SLOT="0"
KEYWORDS="amd64"

RDEPEND="
	chromeos-base/titaniumos-base
	chromeos-base/chromeos-chrome
	chromeos-base/update_engine
	net-firewall/nftables
	sys-apps/flashrom
"
