# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the Apache-2.0 License.

EAPI=7

inherit appid

DESCRIPTION="Offutt update_engine redirect and pinned verification key configuration"
HOMEPAGE="https://titaniumos.org/offutt"
LICENSE="Apache-2.0"
SLOT="0"
KEYWORDS="amd64"

# Patch 0002 verifies FIPS 204 ML-DSA-87 through OpenSSL's EVP "ML-DSA-87"
# provider, which first shipped in OpenSSL 3.5. Refuse to build against older
# OpenSSL rather than produce an image whose updates always fail closed.
RDEPEND="
	chromeos-base/update_engine
	>=dev-libs/openssl-3.5.0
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
	doappid "{717A4105-A3D6-46E2-9E41-717A41050001}" "OTHER"

	insinto /etc/titaniumos
	doins "${FILESDIR}/update_engine.conf"

	insinto /usr/share/titaniumos
	doins "${FILESDIR}/lsb-release.template"

	# Stage Offutt public verification keys from TITANIUMOS_OFFUTT_KEYS_DIR (or FILESDIR)
	# under /usr/share/titaniumos/offutt and install PQC keys into /usr/share/update_engine
	# without colliding with update_engine on /etc/update_engine.conf or update-payload-key.pub.pem.
	local keys_dir="${TITANIUMOS_OFFUTT_KEYS_DIR:-${FILESDIR}}"
	local require_keys="false"
	[[ -n "${TITANIUMOS_OFFUTT_KEYS_DIR:-}" ]] && require_keys="true"
	insinto /usr/share/titaniumos/offutt
	if [[ -f "${keys_dir}/update-payload-key.pub.pem" ]]; then
		doins "${keys_dir}/update-payload-key.pub.pem"
	elif [[ "${require_keys}" == "true" ]]; then
		die "Missing update-payload-key.pub.pem in ${keys_dir}"
	fi
	if [[ -f "${keys_dir}/offutt-ed25519.pub" ]]; then
		doins "${keys_dir}/offutt-ed25519.pub"
		insinto /usr/share/update_engine
		doins "${keys_dir}/offutt-ed25519.pub"
	elif [[ "${require_keys}" == "true" ]]; then
		die "Missing offutt-ed25519.pub in ${keys_dir}"
	fi
	if [[ -f "${keys_dir}/offutt-mldsa87.pub" ]]; then
		insinto /usr/share/titaniumos/offutt
		doins "${keys_dir}/offutt-mldsa87.pub"
		insinto /usr/share/update_engine
		doins "${keys_dir}/offutt-mldsa87.pub"
	elif [[ "${require_keys}" == "true" ]]; then
		die "Missing offutt-mldsa87.pub in ${keys_dir}"
	fi
}

pkg_postinst() {
	local ue_dir="${EROOT%/}/usr/share/update_engine"
	local key_src="${EROOT%/}/usr/share/titaniumos/offutt/update-payload-key.pub.pem"
	if [[ -f "${key_src}" ]]; then
		mkdir -p "${ue_dir}" || die
		cp -f "${key_src}" "${ue_dir}/update-payload-key.pub.pem" || die
	fi
}
