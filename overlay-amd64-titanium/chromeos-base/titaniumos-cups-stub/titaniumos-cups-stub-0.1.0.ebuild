# Copyright (c) 2026 Andrew D. Paolucci
# Distributed under the terms of the MIT License.

EAPI=7

inherit toolchain-funcs

DESCRIPTION="Minimal fail-closed libcups.so.2 stub for prebuilt chromeos-chrome while net-print/cups is masked"
HOMEPAGE="https://titaniumos.org/features"
SRC_URI=""
LICENSE="MIT"
SLOT="0"
KEYWORDS="amd64"

RDEPEND="!net-print/cups"

S="${WORKDIR}"

src_unpack() {
	cp "${FILESDIR}/cups-stub.c" "${WORKDIR}/cups-stub.c" || die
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
