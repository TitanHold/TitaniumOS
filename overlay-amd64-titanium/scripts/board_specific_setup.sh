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

	# cros build-image --version sets the image dir (R161-<version>-a1), whereas
	# cros_set_lsb_release and cros_generate_os_release fall back to ChromiumOS
	# chromeos_version.sh (e.g. 16913.0.0). Stamp the 4-part Offutt/TitaniumOS
	# release version before rebrand_rootfs.sh (and before cros_make_image_bootable
	# hashes /etc/lsb-release) so update_engine sees the real running version.
	if [[ -n "${TITANIUMOS_RELEASE_VERSION:-}" ]]; then
		if [[ "${TITANIUMOS_RELEASE_VERSION}" =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then
			local lsb_file="${root_fs_dir}/etc/lsb-release"
			if [[ ! -f "${lsb_file}" ]]; then
				die "board_finalize_base_image: missing ${lsb_file}"
			fi
			if grep -q '^CHROMEOS_RELEASE_VERSION=' "${lsb_file}"; then
				sudo sed -i -E "s|^CHROMEOS_RELEASE_VERSION=.*|CHROMEOS_RELEASE_VERSION=${TITANIUMOS_RELEASE_VERSION}|" "${lsb_file}" || die
			else
				printf 'CHROMEOS_RELEASE_VERSION=%s\n' "${TITANIUMOS_RELEASE_VERSION}" | sudo tee -a "${lsb_file}" >/dev/null || die
			fi
			local os_file="${root_fs_dir}/etc/os-release"
			if [[ -f "${os_file}" ]] && grep -q '^BUILD_ID=' "${os_file}"; then
				sudo sed -i -E "s|^BUILD_ID=.*|BUILD_ID=${TITANIUMOS_RELEASE_VERSION}|" "${os_file}" || die
			fi
		elif [[ "${TITANIUMOS_RELEASE_VERSION}" =~ ^[0-9]+(\.[0-9]+)*$ ]]; then
			die "board_finalize_base_image: numeric TITANIUMOS_RELEASE_VERSION='${TITANIUMOS_RELEASE_VERSION}' must have 4 dot-separated parts (YYYY.MM.DD.RR)"
		fi
	fi

	sudo "${rebrand_script}" "${root_fs_dir}" || die "TitaniumOS rootfs branding failed"

	local hardening_script="${root_fs_dir}/usr/share/titaniumos/hardening/harden_rootfs_inits.sh"
	if [[ ! -x "${hardening_script}" ]]; then
		die "board_finalize_base_image: missing executable ${hardening_script} (is chromeos-base/titaniumos-hardening installed?)"
	fi
	sudo "${hardening_script}" "${root_fs_dir}" || die "TitaniumOS rootfs init hardening failed"

	# Dev-only OTA end-to-end KVM test trust & serial command channel (docs/OTA-E2E-TEST-DESIGN.md).
	# Triple-gated in build-image.sh and re-checked here against the dev-autologin autologin-prepare binary
	# so this block can never run on a base, appliance or release image.
	if [[ -n "${TITANIUMOS_OTA_TEST_CA_IN_CHROOT:-}" ]]; then
		if [[ ! -x "${root_fs_dir}/usr/libexec/titaniumos/autologin-prepare" ]]; then
			die "SECURITY ERROR: TITANIUMOS_OTA_TEST_CA_IN_CHROOT set on a non-dev-autologin rootfs"
		fi
		if [[ ! -f "${TITANIUMOS_OTA_TEST_CA_IN_CHROOT}" ]]; then
			die "board_finalize_base_image: missing staged OTA test CA: ${TITANIUMOS_OTA_TEST_CA_IN_CHROOT}"
		fi
		local ca_dir="${root_fs_dir}/usr/share/chromeos-ca-certificates"
		local ca_file="titaniumos-ota-test-ca.pem"
		sudo mkdir -p "${ca_dir}" || die
		sudo install -m 0644 "${TITANIUMOS_OTA_TEST_CA_IN_CHROOT}" "${ca_dir}/${ca_file}" || die
		local h_new h_old
		h_new="$(openssl x509 -noout -subject_hash -in "${TITANIUMOS_OTA_TEST_CA_IN_CHROOT}")" || die "openssl subject_hash failed on OTA test CA"
		h_old="$(openssl x509 -noout -subject_hash_old -in "${TITANIUMOS_OTA_TEST_CA_IN_CHROOT}")" || die "openssl subject_hash_old failed on OTA test CA"
		local h
		for h in "${h_new}" "${h_old}"; do
			if [[ ! "${h}" =~ ^[0-9a-fA-F]{8}$ ]]; then
				die "board_finalize_base_image: invalid X.509 subject hash '${h}' for OTA test CA"
			fi
			sudo ln -sfn "${ca_file}" "${ca_dir}/${h}.0" || die
		done
		if [[ -L "${root_fs_dir}/etc/hosts" ]]; then
			sudo rm -f "${root_fs_dir}/etc/hosts" || die
		fi
		local existing_hosts
		if [[ -f "${root_fs_dir}/etc/hosts" ]]; then
			existing_hosts="$(cat "${root_fs_dir}/etc/hosts")" || die
		else
			existing_hosts=$'127.0.0.1 localhost\n::1 localhost'
		fi
		printf '%s\n10.0.2.100 offutt.ca\n' "${existing_hosts}" | sudo tee "${root_fs_dir}/etc/hosts" >/dev/null || die
		sudo chmod 0644 "${root_fs_dir}/etc/hosts" || die
		sudo tee "${root_fs_dir}/etc/init/titaniumos-ota-e2e-serial.conf" >/dev/null <<'OTASER' || die
description "Dev-only OTA E2E KVM serial command agent on /dev/ttyS1"
start on started system-services
stop on stopping system-services
oom score 0
respawn

script
  [ -c /dev/ttyS1 ] || { sleep 3600; exit 0; }
  stty -F /dev/ttyS1 115200 raw -echo 2>/dev/null || true
  exec </dev/ttyS1 >/dev/ttyS1 2>/dev/null
  printf 'TIOS_OTA_READY\n'
  while IFS=' ' read -r tag payload; do
    tag="$(printf '%s' "${tag}" | tr -d '\r')"
    payload="$(printf '%s' "${payload}" | tr -d '\r')"
    [ "${tag}" = "TIOS_CMD" ] || continue
    cmd="$(printf '%s' "${payload}" | base64 -d 2>/dev/null || true)"
    out_file="$(mktemp /tmp/tios-ota-cmd.XXXXXX)"
    rc=0
    /bin/bash -c "${cmd}" >"${out_file}" 2>&1 || rc=$?
    b64="$(base64 -w0 <"${out_file}" 2>/dev/null || base64 <"${out_file}" | tr -d '\r\n')"
    rm -f "${out_file}"
    printf 'TIOS_OUT %d %s\n' "${rc}" "${b64}"
  done
end script
OTASER
		sudo chmod 0644 "${root_fs_dir}/etc/init/titaniumos-ota-e2e-serial.conf" || die
	fi
}
