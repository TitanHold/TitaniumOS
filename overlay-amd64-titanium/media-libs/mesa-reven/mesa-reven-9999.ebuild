# Copyright 1999-2019 Gentoo Foundation
# Distributed under the terms of the GNU General Public License v2

EAPI=7

CROS_WORKON_PROJECT="chromiumos/third_party/mesa"
CROS_WORKON_EGIT_BRANCH="chromeos-reven"
CROS_WORKON_LOCALNAME="mesa-reven"

PYTHON_COMPAT=( python3_11 )

inherit flag-o-matic meson python-any-r1 cros-toolchain-funcs cros-workon

DESCRIPTION="The Mesa 3D Graphics Library"
HOMEPAGE="http://mesa3d.org/"

# Most of the code is MIT/X11.
# ralloc is LGPL-3
# GLES[2]/gl[2]{,ext,platform}.h are SGI-B-2.0
LICENSE="MIT LGPL-3 SGI-B-2.0"
KEYWORDS="~*"

VIDEO_CARDS="amdgpu intel iris llvmpipe nouveau radeon radeonsi virgl vmware"
for card in ${VIDEO_CARDS}; do
	IUSE_VIDEO_CARDS+=" video_cards_${card}"
done

IUSE="${IUSE_VIDEO_CARDS}
	debug dri egl +gallium -gbm gles1 gles2
	kvm_guest llvm +nptl pic selinux shared-glapi vulkan wayland zstd
	libglvnd vkms"

REQUIRED_USE="video_cards_amdgpu? ( llvm )
	video_cards_radeonsi? ( llvm )
	video_cards_llvmpipe? ( llvm )"

COMMON_DEPEND="
	dev-libs/expat:=
	sys-libs/zlib:=
	llvm? ( virtual/libelf:= )
	vulkan? ( virtual/libudev:= )
	x11-libs/libva:=
	zstd? ( app-arch/zstd )
	>=x11-libs/libdrm-2.4.121:=
"

RDEPEND="${COMMON_DEPEND}
	libglvnd? ( media-libs/libglvnd:= )
"

DEPEND="${COMMON_DEPEND}
	dev-libs/libxml2:=
	x11-base/xorg-proto:=
	llvm? ( sys-devel/llvm:= )
	wayland? ( >=dev-libs/wayland-protocols-1.41:= )
"

if [[ "${PV}" == "9999" ]]; then
	MESA_CLC_DEP=">=dev-util/mesa_clc-26.1"
else
	MESA_CLC_DEP="dev-util/mesa_clc:$(ver_cut 1-2)"
fi

BDEPEND="
	virtual/pkgconfig
	sys-devel/bison
	sys-devel/flex
	vulkan? ( dev-util/glslang )
	video_cards_intel? ( ${MESA_CLC_DEP} )
	video_cards_iris? ( ${MESA_CLC_DEP} )
	$(python_gen_any_dep '
		dev-python/mako[${PYTHON_USEDEP}]
		dev-python/packaging[${PYTHON_USEDEP}]
		dev-python/pyyaml[${PYTHON_USEDEP}]
	')
"

python_check_deps() {
	python_has_version -b \
		"dev-python/mako[${PYTHON_USEDEP}]" \
		"dev-python/packaging[${PYTHON_USEDEP}]" \
		"dev-python/pyyaml[${PYTHON_USEDEP}]"
}

pkg_setup() {
	python-any-r1_pkg_setup
	cros-workon_pkg_setup
}

src_prepare() {
	default

	# Use mesa_clc and vtn_bindgen2 corresponding to our version.
	local clc_ver
	clc_ver="$(ver_cut 1-2 "$(<VERSION)")"
	sed -i \
		-e "s:find_program('mesa_clc':find_program('mesa_clc-$(ver_cut 1-2)', 'mesa_clc-${clc_ver}', 'mesa_clc':" \
		-e "s:find_program('vtn_bindgen2':find_program('vtn_bindgen2-$(ver_cut 1-2)', 'vtn_bindgen2-${clc_ver}', 'vtn_bindgen2':" \
		meson.build || die
}

driver_list() {
	local drivers="$(sort -u <<< "${1// /$'\n'}")"
	echo "${drivers//$'\n'/,}"
}

src_configure() {
	tc-getPROG PKG_CONFIG pkg-config

	cros_optimize_package_for_speed
	# glibc 2.43 C23 const-preserving string macros (strchr/strstr) trigger
	# discards-qualifiers warnings under Mesa 24.0's -Werror=incompatible-pointer-types.
	append-cflags -Wno-error=incompatible-pointer-types-discards-qualifiers
	# For llvmpipe on ARM we'll get errors about being unable to resolve
	# "__aeabi_unwind_cpp_pr1" if we don't include this flag; seems wise
	# to include it for all platforms though.
	use video_cards_llvmpipe && append-flags "-rtlib=libgcc -shared-libgcc --unwindlib=libgcc -lpthread"

	if use !gallium && use !vulkan; then
		ewarn "You enabled neither gallium nor vulkan "
		ewarn "USE flags. No hardware drivers will be built."
	fi

	# Configurable gallium drivers
	if use gallium; then
		gallium_enable video_cards_llvmpipe llvmpipe

		# Intel code
		gallium_enable video_cards_intel crocus
		gallium_enable video_cards_iris iris

		# Nouveau code
		gallium_enable video_cards_nouveau nouveau

		# ATI / AMD code
		gallium_enable video_cards_radeon r300 r600
		if use video_cards_amdgpu || use video_cards_radeonsi; then
			GALLIUM_DRIVERS+=(radeonsi)
		fi

		gallium_enable video_cards_virgl virgl

		gallium_enable video_cards_vmware svga
	fi

	if use vulkan; then
		vulkan_enable video_cards_intel intel
		if use video_cards_amdgpu || use video_cards_radeonsi; then
			VULKAN_DRIVERS+=(amd)
		fi
	fi

	if use video_cards_intel || use video_cards_iris; then
		emesonargs+=( -Dmesa-clc=system )
	fi

	if use llvm; then
		emesonargs+=( -Dshared-llvm=disabled )
		export LLVM_CONFIG=${SYSROOT}/usr/lib/llvm/bin/llvm-config-host
	fi

	emesonargs+=(
		-Dglx=disabled
		$(meson_feature llvm)
		-Damd-use-llvm=false
		-Ddisplay-info=disabled
		-Dunversion-libgallium=true
		# Set platforms empty to get only surfaceless. This works better
		# than explicitly setting surfaceless because it forces it to be
		# the default. b/206629705
		-Dplatforms=''
		-Dshader-cache-default=false
		$(meson_feature libglvnd glvnd)
		$(meson_feature egl)
		$(meson_feature gbm)
		$(meson_feature gles1)
		$(meson_feature gles2)
		$(meson_feature zstd)
		-Dgallium-drivers="$(driver_list "${GALLIUM_DRIVERS[*]}")"
		-Dvulkan-drivers="$(driver_list "${VULKAN_DRIVERS[*]}")"
		--buildtype $(usex debug debug release)
		-Dgallium-va=enabled
		-Dva-libs-path="${EPREFIX}/usr/$(get_libdir)/va/drivers"
		-Dvideo-codecs="h264dec,h264enc,h265dec,h265enc,vc1dec"
	)

	meson_src_configure
}

src_install() {
	meson_src_install

	# Remove redundant GLES headers
	rm -f "${D}"/usr/include/{EGL,GLES2,GLES3,KHR}/*.h || die "Removing GLES headers failed."

	# Set driconf option to enable S3TC hardware decompression
	insinto "/etc/"
	doins "${FILESDIR}"/drirc

	# VM boards use vkms for display output. Install a configuration
	# file that causes mesa to load kms-swrast instead of swrast
	# with vkms.
	if use vkms; then
		insinto "/usr/share/drirc.d"
		doins "${FILESDIR}"/01-vkms.conf
	fi
}

# $1 - VIDEO_CARDS flag (check skipped for "--")
# other args - names of drivers to enable

gallium_enable() {
	if [[ $1 == -- ]] || use "$1"; then
		shift
		GALLIUM_DRIVERS+=("$@")
	fi
}

vulkan_enable() {
	if [[ $1 == -- ]] || use "$1"; then
		shift
		VULKAN_DRIVERS+=("$@")
	fi
}
