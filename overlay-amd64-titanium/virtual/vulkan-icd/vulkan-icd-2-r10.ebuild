# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the MIT License.

EAPI="7"

DESCRIPTION="Virtual for presence of a Vulkan ICD (TitaniumOS Linux 6.6 Mesa 24)"
LICENSE="metapackage"
SLOT="0"
KEYWORDS="*"
IUSE=""

RDEPEND="
	media-libs/vulkan-loader
	media-libs/mesa-reven[vulkan]
"
DEPEND=""
