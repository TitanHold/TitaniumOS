# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the MIT License.

EAPI=7

DESCRIPTION="Vanadium-style hardened Chromium managed policies and flags for TitaniumOS"
HOMEPAGE="https://titaniumos.org/features"
LICENSE="MIT"
SLOT="0"
KEYWORDS="amd64"
IUSE="titaniumos_autologin"

RDEPEND="
	chromeos-base/chromeos-chrome
	chromeos-base/titaniumos-cups-stub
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
}

src_install() {
	insinto /etc/chromium/policies/managed
	if use titaniumos_autologin; then
		sed \
			-e 's/"AllowScreenLock": true/"AllowScreenLock": false/' \
			-e 's/"ChromeOsLockOnIdleSuspend": true/"ChromeOsLockOnIdleSuspend": false/' \
			"${FILESDIR}/titaniumos-hardening.json" > "${T}/titaniumos-hardening.json" || die
		doins "${T}/titaniumos-hardening.json"
	else
		doins "${FILESDIR}/titaniumos-hardening.json"
	fi

	# Stage chrome_dev.conf under /etc/titaniumos to avoid Portage
	# collision-protect with chromeos-base/chromeos-login on /etc/chrome_dev.conf.
	insinto /etc/titaniumos
	doins "${FILESDIR}/chrome_dev.conf"
}

pkg_postinst() {
	install -d -m 0755 "${EROOT}/etc" || die
	install -m 0644 "${EROOT}/etc/titaniumos/chrome_dev.conf" \
		"${EROOT}/etc/chrome_dev.conf" || die
}
