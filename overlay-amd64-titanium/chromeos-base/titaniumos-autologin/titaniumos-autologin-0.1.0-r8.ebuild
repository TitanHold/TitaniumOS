# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the Apache-2.0 License.

EAPI=7

DESCRIPTION="Zero-OOBE persistent TitaniumUser autologin provisioning via local TPM2 cryptohome"
HOMEPAGE="https://titaniumos.org"
LICENSE="Apache-2.0"
SLOT="0"
KEYWORDS="amd64"

RDEPEND="
	app-misc/jq
	chromeos-base/chromeos-login
	chromeos-base/cryptohome
	dev-libs/glib
	dev-libs/openssl
	sys-apps/restorecon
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
	exeinto /usr/libexec/titaniumos
	doexe "${FILESDIR}/autologin-prepare"
}
