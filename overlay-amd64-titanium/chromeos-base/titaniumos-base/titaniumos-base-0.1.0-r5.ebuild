# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the Apache-2.0 License.

EAPI=7

DESCRIPTION="Meta-package pulling in all TitaniumOS security, de-Googling, branding, and optional dev autologin packages"
HOMEPAGE="https://titaniumos.org"
LICENSE="metapackage"
SLOT="0"
KEYWORDS="amd64"
IUSE="+hardened_malloc +offutt_updates +crosvm_strict_isolation titaniumos_autologin"

RDEPEND="
	chromeos-base/titaniumos-hardening
	chromeos-base/titaniumos-browser-policy
	titaniumos_autologin? ( chromeos-base/titaniumos-autologin )
	chromeos-base/titaniumos-branding
	chromeos-base/titaniumos-net-vm-isolation[crosvm_strict_isolation=]
	offutt_updates? ( chromeos-base/titaniumos-offutt-config )
	hardened_malloc? ( sys-libs/hardened_malloc )
"
