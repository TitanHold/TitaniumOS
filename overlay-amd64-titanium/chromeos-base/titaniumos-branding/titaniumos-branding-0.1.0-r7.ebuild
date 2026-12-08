# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the MIT License.

EAPI=7

inherit osreleased

DESCRIPTION="TitaniumOS boot splash, wallpapers, OS metadata, browser branding, and start page"
HOMEPAGE="https://titaniumos.org"
LICENSE="MIT"
SLOT="0"
KEYWORDS="amd64"

BDEPEND="
	app-arch/zstd
	dev-lang/python
	dev-python/pillow
	gnome-base/librsvg
"

RDEPEND="
	chromeos-base/chromeos-chrome
	chromeos-base/chromiumos-assets
"

S="${WORKDIR}"

src_unpack() {
	cat <<'EOF' > "${WORKDIR}/LICENSE" || die
MIT License

Copyright (c) 2026 Andrew D. Paolucci

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
EOF
	mkdir -p "${WORKDIR}/generated" || die
}

src_compile() {
	python3 "${FILESDIR}/generate_assets.py" \
		--mark-svg "${FILESDIR}/titanium-mark.svg" \
		--favicon-svg "${FILESDIR}/favicon.svg" \
		--out "${WORKDIR}/generated" || die "generate_assets.py failed"
}

src_install() {
	# OS identity via /etc/os-release.d (merged by cros_generate_os_release;
	# keeps ID=chromiumos for downstream tooling compatibility).
	do_osrelease_field "NAME" "TitaniumOS"
	do_osrelease_field "ID" "chromiumos"
	do_osrelease_field "PRETTY_NAME" "TitaniumOS"
	do_osrelease_field "HOME_URL" "https://titaniumos.org"
	do_osrelease_field "BUG_REPORT_URL" "https://github.com/adpaolucci/TitaniumOS/issues"

	# Separate drop-in Chrome managed policy (Ash-Chrome R161 reads /etc/chromium/policies/managed)
	insinto /etc/chromium/policies/managed
	doins "${FILESDIR}/titaniumos-branding.json"

	# Frecon boot splash background hex (read by /etc/init/boot-splash.conf; no file collision)
	insinto /usr/share/chromeos-assets
	newins - splash_background <<< "0xff0d1015"

	# Wallpapers (login_manager/chrome_setup.cc checks oem_large/small.jpg first; no file collision)
	insinto /usr/share/chromeos-assets/wallpaper
	doins "${WORKDIR}/generated/wallpaper/"*.jpg

	# Offline TitaniumOS start page under /usr/share/chromeos-assets (ChromeOS file:// allowlisted)
	insinto /usr/share/chromeos-assets/titaniumos/start
	doins "${FILESDIR}/start/index.html"
	doins "${FILESDIR}/titanium-mark.svg"
	doins "${FILESDIR}/favicon.svg"

	# Stage generated splash frames, product logos, user avatar, and rebrander scripts
	# for board_finalize_base_image() in board_specific_setup.sh (zero Portage collisions).
	insinto /usr/share/titaniumos/branding/assets/splash/100_percent
	doins "${WORKDIR}/generated/splash/100_percent/"boot_splash_frame*.png

	insinto /usr/share/titaniumos/branding/assets/splash/200_percent
	doins "${WORKDIR}/generated/splash/200_percent/"boot_splash_frame*.png

	insinto /usr/share/titaniumos/branding/assets/logos
	doins "${WORKDIR}/generated/logos/"*

	exeinto /usr/share/titaniumos/branding
	doexe "${FILESDIR}/rebrand_chrome_paks.py"
	doexe "${FILESDIR}/rebrand_rootfs.sh"
}
