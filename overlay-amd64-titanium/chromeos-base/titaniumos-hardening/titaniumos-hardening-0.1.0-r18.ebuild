# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the MIT License.

EAPI=7

DESCRIPTION="TitaniumOS kernel sysctls, modprobe blacklists, USBGuard rules, NTS chrony, and boot enforcement"
HOMEPAGE="https://titaniumos.org/features"
LICENSE="MIT"
SLOT="0"
KEYWORDS="amd64"
IUSE="+usbguard"

RDEPEND="
	net-misc/chrony
	sys-apps/kmod
	sys-apps/upstart
	sys-process/procps
	usbguard? ( sys-apps/usbguard )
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
	insinto /etc/sysctl.d
	doins "${FILESDIR}/99-titaniumos-kspp.conf"

	insinto /etc/modprobe.d
	doins "${FILESDIR}/titaniumos-blacklist.conf"

	insinto /etc/init
	doins "${FILESDIR}/boot-complete.override"
	doins "${FILESDIR}/chronyd.conf"
	doins "${FILESDIR}/cras.override"
	doins "${FILESDIR}/heartd.override"
	doins "${FILESDIR}/sysrq-init.override"
	doins "${FILESDIR}/titaniumos-hardening.conf"
	doins "${FILESDIR}/titaniumos-hardening-audit.conf"
	doins "${FILESDIR}/traced.override"
	doins "${FILESDIR}/traced_probes.override"
	doins "${FILESDIR}/u2fd.override"
	doins "${FILESDIR}/ureadahead.override"
	doins "${FILESDIR}/ureadahead-corruption-check.override"
	if use usbguard; then
		doins "${FILESDIR}/usbguard.override"
	fi

	# Stage chrony and usbguard configs under /etc/titaniumos to avoid
	# Portage collision-protect against net-misc/chrony and sys-apps/usbguard.
	insinto /etc/titaniumos
	doins "${FILESDIR}/chrony-nts.conf"
	if use usbguard; then
		doins "${FILESDIR}/usbguard-rules.conf"
	fi

	exeinto /usr/share/titaniumos/hardening
	doexe "${FILESDIR}/harden_rootfs_inits.sh"

	insinto /etc/gesture
	doins "${FILESDIR}/50-hyperv-mouse.conf"
}

pkg_postinst() {
	install -d -m 0755 "${EROOT}/etc/chrony" || die
	install -m 0644 "${EROOT}/etc/titaniumos/chrony-nts.conf" \
		"${EROOT}/etc/chrony/chrony.conf" || die

	if use usbguard; then
		install -d -m 0755 "${EROOT}/etc/usbguard" || die
		install -m 0600 "${EROOT}/etc/titaniumos/usbguard-rules.conf" \
			"${EROOT}/etc/usbguard/rules.conf" || die

		local uid gid
		uid=$(awk -F: '$1 == "usbguard" {print $3; exit}' "${EROOT}/etc/passwd" 2>/dev/null)
		gid=$(awk -F: '$1 == "usbguard" {print $3; exit}' "${EROOT}/etc/group" 2>/dev/null)
		if [[ -n "${uid}" && -n "${gid}" ]]; then
			chown "${uid}:${gid}" "${EROOT}/etc/usbguard/rules.conf" || die
		else
			chown usbguard:usbguard "${EROOT}/etc/usbguard/rules.conf" 2>/dev/null || true
		fi
	fi
}
