# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the MIT License.

EAPI=7

DESCRIPTION="Meta-package pulling in all TitaniumOS security, de-Googling, branding, and autologin packages"
HOMEPAGE="https://titaniumos.org"
LICENSE="metapackage"
SLOT="0"
KEYWORDS="amd64"
IUSE="+hardened_malloc +offutt_updates +crosvm_strict_isolation"

RDEPEND="
	chromeos-base/titaniumos-hardening
	chromeos-base/titaniumos-browser-policy
	chromeos-base/titaniumos-autologin
	chromeos-base/titaniumos-branding
	offutt_updates? ( chromeos-base/titaniumos-offutt-config )
	crosvm_strict_isolation? ( chromeos-base/titaniumos-net-vm-isolation )
	hardened_malloc? ( sys-libs/hardened_malloc )
"
