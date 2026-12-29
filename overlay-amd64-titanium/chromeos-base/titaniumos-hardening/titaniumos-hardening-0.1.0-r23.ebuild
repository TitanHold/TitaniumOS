# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the Apache-2.0 License.

EAPI=7

DESCRIPTION="TitaniumOS kernel sysctls, modprobe blacklists, USBGuard rules, NTS chrony, and boot enforcement"
HOMEPAGE="https://titaniumos.org/features"
LICENSE="Apache-2.0"
SLOT="0"
KEYWORDS="amd64"
IUSE="+usbguard +hardened_malloc"

RDEPEND="
	net-misc/chrony
	sys-apps/kmod
	sys-apps/upstart
	sys-process/procps
	hardened_malloc? ( sys-libs/hardened_malloc )
	usbguard? ( sys-apps/usbguard )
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
