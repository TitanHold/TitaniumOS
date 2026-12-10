# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the MIT License.

EAPI=7

inherit appid

DESCRIPTION="Offutt update_engine redirect and pinned verification key configuration"
HOMEPAGE="https://titaniumos.org/offutt"
LICENSE="MIT"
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
	doappid "{717A4105-A3D6-46E2-9E41-717A41050001}" "OTHER"

	insinto /etc/titaniumos
	doins "${FILESDIR}/update_engine.conf"

	insinto /usr/share/titaniumos
	doins "${FILESDIR}/lsb-release.template"

	# Stage Offutt public verification keys from TITANIUMOS_OFFUTT_KEYS_DIR (or FILESDIR)
	# under /usr/share/titaniumos/offutt and install PQC keys into /usr/share/update_engine
	# without colliding with update_engine on /etc/update_engine.conf or update-payload-key.pub.pem.
	local keys_dir="${TITANIUMOS_OFFUTT_KEYS_DIR:-${FILESDIR}}"
	insinto /usr/share/titaniumos/offutt
	if [[ -f "${keys_dir}/update-payload-key.pub.pem" ]]; then
		doins "${keys_dir}/update-payload-key.pub.pem"
	fi
	if [[ -f "${keys_dir}/offutt-ed25519.pub" ]]; then
		doins "${keys_dir}/offutt-ed25519.pub"
		insinto /usr/share/update_engine
		doins "${keys_dir}/offutt-ed25519.pub"
	fi
	if [[ -f "${keys_dir}/offutt-mldsa87.pub" ]]; then
		insinto /usr/share/titaniumos/offutt
		doins "${keys_dir}/offutt-mldsa87.pub"
		insinto /usr/share/update_engine
		doins "${keys_dir}/offutt-mldsa87.pub"
	fi
}

pkg_postinst() {
	local ue_dir="${ROOT%/}/usr/share/update_engine"
	local key_src="${ROOT%/}/usr/share/titaniumos/offutt/update-payload-key.pub.pem"
	if [[ -f "${key_src}" ]]; then
		mkdir -p "${ue_dir}" || die
		cp -f "${key_src}" "${ue_dir}/update-payload-key.pub.pem" || die
	fi
}
