"""Read only the current Secure Boot flags and TPM version, never keys or PCRs."""
import json
from pathlib import Path
import subprocess


def efi_flag(name):
    path = Path('/sys/firmware/efi/efivars') / (name + '-8be4df61-93ca-11d2-aa0d-00e098032b8c')
    try:
        data = path.read_bytes()
    except OSError:
        return None
    # efivarfs returns four attribute bytes before the one-byte variable.
    return data[4] if len(data) == 5 and data[4] in (0, 1) else None


def boot_status():
    secure = efi_flag('SecureBoot')
    try:
        lines = subprocess.check_output(
            ['/usr/bin/mokutil', '--sb-state'], env={'LC_ALL': 'C'},
            text=True, timeout=5, stderr=subprocess.DEVNULL,
        ).splitlines()
    except (OSError, subprocess.SubprocessError):
        lines = []
    mok = {'SecureBoot disabled': 0, 'SecureBoot enabled': 1}.get(lines[0]) if lines else None
    try:
        version = int(Path('/sys/class/tpm/tpm0/tpm_version_major').read_text())
    except (OSError, ValueError):
        version = None
    return dict(efi_secure_boot=secure, efi_setup_mode=efi_flag('SetupMode'),
                mokutil_secure_boot=mok, tpm_major=version, attestation_performed=False,
                secure_boot_confirmed_enabled=(secure == mok == 1))


if __name__ == '__main__':
    print(json.dumps(boot_status(), indent=2))
