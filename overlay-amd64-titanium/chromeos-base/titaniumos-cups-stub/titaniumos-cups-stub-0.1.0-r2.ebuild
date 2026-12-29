# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the Apache-2.0 License.

EAPI=7

inherit toolchain-funcs

DESCRIPTION="Minimal fail-closed libcups.so.2 stub for prebuilt chromeos-chrome while net-print/cups is masked"
HOMEPAGE="https://titaniumos.org/features"
SRC_URI=""
LICENSE="Apache-2.0"
SLOT="0"
KEYWORDS="amd64"

RDEPEND="!net-print/cups"

S="${WORKDIR}"

src_unpack() {
	cp "${FILESDIR}/cups-stub.c" "${WORKDIR}/cups-stub.c" || die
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

src_compile() {
	local cc
	cc="$(tc-getCC)"
	# shellcheck disable=SC2086
	"${cc}" ${CFLAGS} ${CPPFLAGS} ${LDFLAGS} \
		-fPIC -shared -Wl,-soname,libcups.so.2 \
		-Wall -Wextra -Werror \
		-o libcups.so.2 cups-stub.c || die "Failed to compile libcups.so.2 stub"
}

src_install() {
	dolib.so libcups.so.2
}
