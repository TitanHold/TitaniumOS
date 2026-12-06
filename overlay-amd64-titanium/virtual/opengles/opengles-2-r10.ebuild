# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the MIT License.

EAPI="7"

DESCRIPTION="Virtual for OpenGLES implementations (TitaniumOS Linux 6.6 Mesa 24)"
LICENSE="metapackage"
SLOT="0"
KEYWORDS="*"
IUSE=""

DEPEND="media-libs/mesa-reven[egl,gles2]"
RDEPEND="${DEPEND}"
