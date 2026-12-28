# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the Apache-2.0 License.

EAPI=7

DESCRIPTION="Vanadium-style hardened Chromium managed policies and flags for TitaniumOS"
HOMEPAGE="https://titaniumos.org/features"
LICENSE="Apache-2.0"
SLOT="0"
KEYWORDS="amd64"
IUSE="titaniumos_autologin"

RDEPEND="
	chromeos-base/chromeos-chrome
	chromeos-base/chromeos-login
	chromeos-base/titaniumos-cups-stub
"

S="${WORKDIR}"

src_unpack() {
	cat <<'EOF' > "${WORKDIR}/LICENSE" || die
Copyright (c) 2026 Andrew D. Paolucci

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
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
