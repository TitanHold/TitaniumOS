#!/bin/bash
# Copyright (c) 2026 Andrew D. Paolucci
# Board-specific image finalization hooks for TitaniumOS (amd64-titanium).

# Invoked by src/scripts/build_library/base_image_util.sh after emerge_to_image,
# cros_set_lsb_release, cros_generate_os_release, and create_legacy_bootloader_templates.sh,
# and before restore_fs_contexts (SELinux) and cros_make_image_bootable (ESP + dm-verity).
board_finalize_base_image() {
	if [[ -z "${root_fs_dir:-}" || ! -d "${root_fs_dir}" ]]; then
		die "board_finalize_base_image: root_fs_dir is unset or missing: '${root_fs_dir:-}'"
	fi

	local rebrand_script="${root_fs_dir}/usr/share/titaniumos/branding/rebrand_rootfs.sh"
	if [[ ! -x "${rebrand_script}" ]]; then
		die "board_finalize_base_image: missing executable ${rebrand_script} (is chromeos-base/titaniumos-branding installed?)"
	fi

	sudo "${rebrand_script}" "${root_fs_dir}" || die "TitaniumOS rootfs branding failed"

	local hardening_script="${root_fs_dir}/usr/share/titaniumos/hardening/harden_rootfs_inits.sh"
	if [[ -x "${hardening_script}" ]]; then
		sudo "${hardening_script}" "${root_fs_dir}" || die "TitaniumOS rootfs init hardening failed"
	fi
}
