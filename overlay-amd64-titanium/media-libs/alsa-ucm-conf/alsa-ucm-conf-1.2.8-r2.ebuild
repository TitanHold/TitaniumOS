# Copyright 1999-2020 Gentoo Authors
# Distributed under the terms of the GNU General Public License v2

EAPI=7

DESCRIPTION="ALSA ucm configuration files"
HOMEPAGE="https://www.alsa-project.org"
SRC_URI="https://www.alsa-project.org/files/pub/lib/${P}.tar.bz2"
LICENSE="BSD"
SLOT="0"
KEYWORDS="*"
IUSE="upstream-ucm2"

PATCHES=(
	"${FILESDIR}/0001-enable-V1-configurations.patch"
)

src_install() {
	insinto /usr/share/alsa/ucm2
	if use upstream-ucm2; then
		# Install upstream BSD-3-Clause UCM2 profiles while preserving
		# conf.d/{HDA-Intel,sof-hda-dsp} owned by media-sound/adhd.
		rm -rf ucm2/conf.d/HDA-Intel ucm2/conf.d/sof-hda-dsp || die
		doins -r ucm2/*
	else
		doins ucm2/ucm.conf
		insinto /usr/share/alsa/ucm2/lib
		doins ucm2/lib/generic.conf
	fi
}
