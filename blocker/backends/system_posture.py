"""Unprivileged host platform, UEFI, TPM2, Kernel Lockdown, IOMMU, and sysctl posture scanner."""

from __future__ import annotations

import configparser
import contextlib
import os
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from blocker.backends import userns
from blocker.i18n import count, tr

EFI_VARS_DIR = Path("/sys/firmware/efi/efivars")
SECURE_BOOT_VAR = EFI_VARS_DIR / "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
SETUP_MODE_VAR = EFI_VARS_DIR / "SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c"
LOCKDOWN_PATH = Path("/sys/kernel/security/lockdown")
LSM_PATH = Path("/sys/kernel/security/lsm")
TPM_CLASS_DIR = Path("/sys/class/tpm")
IOMMU_GROUPS_DIR = Path("/sys/kernel/iommu_groups")
CPU_VULN_DIR = Path("/sys/devices/system/cpu/vulnerabilities")
SYS_BLOCK_DIR = Path("/sys/block")
KWINRC = Path.home() / ".config" / "kwinrc"


@dataclass
class PostureCheck:
    """Single host security/platform posture check."""

    check_id: str
    category: str  # "platform", "kernel", "hardware"
    name: str
    status_label: str
    variant: str  # "green", "amber", "red", "blue", "gray"
    value: str
    summary: str
    guidance: str = ""
    source_path: str = ""
    anti_cheat_relevant: bool = False


@dataclass
class SystemPostureReport:
    """Complete snapshot of host UEFI/TPM/Kernel/Hardware security posture."""

    kernel_release: str = ""
    distro_name: str = ""
    boot_mode: str = "Unknown"
    secure_boot_state: str = "Unknown"
    secure_boot_variant: str = "gray"
    tpm_state: str = "Not Detected"
    tpm_variant: str = "gray"
    lockdown_state: str = "Unknown"
    lockdown_variant: str = "gray"
    lsm_list: list[str] = field(default_factory=list)
    checks: list[PostureCheck] = field(default_factory=list)

    @property
    def hardened_count(self) -> int:
        return sum(1 for c in self.checks if c.variant == "green")

    @property
    def attention_count(self) -> int:
        return sum(1 for c in self.checks if c.variant in ("amber", "red"))

    def format_text_report(self) -> str:
        lines = [
            f"# Blocker System Security Posture ({self.distro_name} · Kernel {self.kernel_release})",
            f"Boot: {self.boot_mode} | Secure Boot: {self.secure_boot_state} | "
            f"TPM: {self.tpm_state} | Lockdown: {self.lockdown_state}",
            f"Active LSMs: {', '.join(self.lsm_list) if self.lsm_list else 'none'}",
            "",
        ]
        for c in self.checks:
            tag = " [Platform/EAC]" if c.anti_cheat_relevant else ""
            lines.append(f"- **{c.name}**{tag}: {c.status_label} ({c.value}) — {c.summary}")
        return "\n".join(lines) + "\n"


def parse_efi_bool_var(raw: bytes) -> bool | None:
    """Parse a 5-byte efivarfs boolean (4-byte EFI attributes + 1-byte value)."""
    if len(raw) < 5:
        return None
    return raw[4] == 1


def parse_lockdown_text(raw: str) -> str:
    """Parse `/sys/kernel/security/lockdown` (e.g. `[integrity] confidentiality`)."""
    for tok in raw.strip().split():
        if tok.startswith("[") and tok.endswith("]") and len(tok) > 2:
            return tok[1:-1].lower()
    return "unknown"


def _read_text(path: Path) -> str | None:
    with contextlib.suppress(OSError):
        return path.read_text(encoding="utf-8", errors="replace").strip()
    return None


def _read_bytes(path: Path) -> bytes | None:
    with contextlib.suppress(OSError):
        return path.read_bytes()
    return None


def _read_distro_name() -> str:
    raw = _read_text(Path("/etc/os-release"))
    if not raw:
        return "Linux"
    for line in raw.splitlines():
        if line.startswith("PRETTY_NAME="):
            return line.split("=", 1)[1].strip().strip('"')
    return "Linux"


def _check_secure_boot() -> tuple[PostureCheck, str, str, str]:
    """Return (PostureCheck, boot_mode, short_state, variant)."""
    efi_dir = Path("/sys/firmware/efi")
    if not efi_dir.exists():
        chk = PostureCheck(
            check_id="secure_boot",
            category="platform",
            name="UEFI Secure Boot",
            status_label="Legacy BIOS",
            variant="amber",
            value="No /sys/firmware/efi",
            summary="System booted in legacy BIOS/CSM mode; Secure Boot is unavailable.",
            guidance="Switch firmware to UEFI mode to enable Secure Boot and signed boot chains.",
            source_path="/sys/firmware/efi",
            anti_cheat_relevant=True,
        )
        return chk, "Legacy BIOS", "Unavailable", "amber"

    sb_bytes = _read_bytes(SECURE_BOOT_VAR)
    sm_bytes = _read_bytes(SETUP_MODE_VAR)
    sb_on = parse_efi_bool_var(sb_bytes) if sb_bytes else None
    sm_on = parse_efi_bool_var(sm_bytes) if sm_bytes else None

    if sb_on is True:
        chk = PostureCheck(
            check_id="secure_boot",
            category="platform",
            name="UEFI Secure Boot",
            status_label="Enabled",
            variant="green",
            value="Enforcing (User Mode)",
            summary="Firmware verifies cryptographic signatures of the bootloader and kernel.",
            guidance="Managed on Arch/CachyOS via sbctl or limine-enroll-config.",
            source_path=str(SECURE_BOOT_VAR),
            anti_cheat_relevant=True,
        )
        return chk, "UEFI", "Enabled", "green"

    if sm_on is True:
        chk = PostureCheck(
            check_id="secure_boot",
            category="platform",
            name="UEFI Secure Boot",
            status_label="Setup Mode",
            variant="amber",
            value="Setup Mode (keys not enrolled)",
            summary="UEFI is in Setup Mode waiting for custom keys; Secure Boot is not yet enforcing.",
            guidance=(
                "On Arch/CachyOS: enroll keys with `sbctl create-keys && sbctl enroll-keys -m` and sign boot files."
            ),
            source_path=str(SETUP_MODE_VAR),
            anti_cheat_relevant=True,
        )
        return chk, "UEFI", "Setup Mode", "amber"

    if sb_on is False:
        chk = PostureCheck(
            check_id="secure_boot",
            category="platform",
            name="UEFI Secure Boot",
            status_label="Disabled",
            variant="amber",
            value="Off",
            summary="UEFI Secure Boot is disabled; required by modern anti-cheat (e.g. EAC) and verified boot.",
            guidance=(
                "Enable Secure Boot in UEFI setup and sign kernels/bootloaders with `sbctl` (or CachyOS Limine tools)."
            ),
            source_path=str(SECURE_BOOT_VAR),
            anti_cheat_relevant=True,
        )
        return chk, "UEFI", "Disabled", "amber"

    chk = PostureCheck(
        check_id="secure_boot",
        category="platform",
        name="UEFI Secure Boot",
        status_label="Unknown",
        variant="gray",
        value="efivars unreadable",
        summary="UEFI detected, but SecureBoot efivar could not be read.",
        source_path=str(SECURE_BOOT_VAR),
        anti_cheat_relevant=True,
    )
    return chk, "UEFI", "Unknown", "gray"


def _check_tpm() -> tuple[PostureCheck, str, str]:
    tpm0 = TPM_CLASS_DIR / "tpm0"
    ver = _read_text(tpm0 / "tpm_version_major")
    has_rm = Path("/dev/tpmrm0").exists()
    if ver == "2":
        chk = PostureCheck(
            check_id="tpm2",
            category="platform",
            name="TPM 2.0",
            status_label="Active",
            variant="green",
            value="TPM 2.0" + (" (/dev/tpmrm0)" if has_rm else ""),
            summary="Hardware or firmware TPM 2.0 is available for attestation, LUKS auto-unlock, and anti-cheat.",
            guidance="Supports systemd-cryptenroll --tpm2-device=auto and platform attestation.",
            source_path=str(tpm0 / "tpm_version_major"),
            anti_cheat_relevant=True,
        )
        return chk, "TPM 2.0", "green"
    if ver == "1":
        chk = PostureCheck(
            check_id="tpm2",
            category="platform",
            name="TPM 2.0",
            status_label="TPM 1.2 Only",
            variant="amber",
            value="TPM 1.2",
            summary="Legacy TPM 1.2 detected; modern attestation and anti-cheat expect TPM 2.0.",
            guidance="Check UEFI settings for fTPM (AMD) or PTT (Intel) to enable TPM 2.0.",
            source_path=str(tpm0 / "tpm_version_major"),
            anti_cheat_relevant=True,
        )
        return chk, "TPM 1.2", "amber"
    chk = PostureCheck(
        check_id="tpm2",
        category="platform",
        name="TPM 2.0",
        status_label="Not Detected",
        variant="amber",
        value="None",
        summary="No TPM device found under /sys/class/tpm/.",
        guidance="Enable AMD fTPM or Intel PTT in your motherboard UEFI firmware settings.",
        source_path=str(TPM_CLASS_DIR),
        anti_cheat_relevant=True,
    )
    return chk, "Not Detected", "amber"


def _check_lockdown() -> tuple[PostureCheck, str, str]:
    raw = _read_text(LOCKDOWN_PATH)
    mode = parse_lockdown_text(raw) if raw else "unavailable"
    if mode in ("integrity", "confidentiality"):
        chk = PostureCheck(
            check_id="lockdown",
            category="platform",
            name="Kernel Lockdown LSM",
            status_label=mode.capitalize(),
            variant="green",
            value=mode,
            summary=(
                "Prevents unsigned kernel modules and direct kernel memory tampering from root."
                if mode == "integrity"
                else "Strictest mode: blocks unsigned modules and kernel memory reads (including eBPF/kprobes)."
            ),
            guidance=(
                "Note: 'confidentiality' may restrict live eBPF monitors; 'integrity' is the standard desktop choice."
            ),
            source_path=str(LOCKDOWN_PATH),
            anti_cheat_relevant=True,
        )
        return chk, mode.capitalize(), "green"

    if mode == "none":
        chk = PostureCheck(
            check_id="lockdown",
            category="platform",
            name="Kernel Lockdown LSM",
            status_label="None",
            variant="amber",
            value="none (unlocked)",
            summary="Kernel lockdown is inactive; root can load unsigned modules or modify kernel memory.",
            guidance=(
                "Enable Secure Boot (auto-enables integrity on many kernels) or add "
                "`lockdown=integrity` to kernel cmdline."
            ),
            source_path=str(LOCKDOWN_PATH),
            anti_cheat_relevant=True,
        )
        return chk, "None", "amber"

    chk = PostureCheck(
        check_id="lockdown",
        category="platform",
        name="Kernel Lockdown LSM",
        status_label="Unavailable",
        variant="gray",
        value="not enabled in kernel",
        summary="Kernel does not expose /sys/kernel/security/lockdown.",
        source_path=str(LOCKDOWN_PATH),
        anti_cheat_relevant=True,
    )
    return chk, "Unavailable", "gray"


def _check_iommu() -> PostureCheck:
    groups = 0
    if IOMMU_GROUPS_DIR.is_dir():
        with contextlib.suppress(OSError):
            groups = sum(1 for _ in IOMMU_GROUPS_DIR.iterdir())
    if groups > 0:
        return PostureCheck(
            check_id="iommu",
            category="platform",
            name="IOMMU / DMA Protection",
            status_label="Active",
            variant="green",
            value=f"{groups} IOMMU groups",
            summary=(
                "Hardware DMA remapping (Intel VT-d / AMD-Vi) isolates PCIe/Thunderbolt devices "
                "from arbitrary RAM access."
            ),
            source_path=str(IOMMU_GROUPS_DIR),
            anti_cheat_relevant=True,
        )
    return PostureCheck(
        check_id="iommu",
        category="platform",
        name="IOMMU / DMA Protection",
        status_label="Inactive",
        variant="amber",
        value="0 groups",
        summary="No IOMMU groups detected; PCIe/Thunderbolt DMA protection is inactive.",
        guidance="Enable Intel VT-d or AMD-Vi (IOMMU) in UEFI firmware settings.",
        source_path=str(IOMMU_GROUPS_DIR),
        anti_cheat_relevant=True,
    )


def _check_luks() -> PostureCheck:
    luks_vols: list[str] = []
    if SYS_BLOCK_DIR.is_dir():
        with contextlib.suppress(OSError):
            for entry in SYS_BLOCK_DIR.iterdir():
                if not entry.name.startswith("dm-"):
                    continue
                uuid = _read_text(entry / "dm" / "uuid") or ""
                if uuid.startswith("CRYPT-LUKS"):
                    ver = "LUKS2" if uuid.startswith("CRYPT-LUKS2") else "LUKS"
                    luks_vols.append(f"{entry.name} ({ver})")
    if luks_vols:
        return PostureCheck(
            check_id="luks",
            category="platform",
            name="Disk Encryption (LUKS)",
            status_label="Active",
            variant="green",
            value=", ".join(luks_vols[:3]),
            summary="Encrypted dm-crypt/LUKS volumes protect data at rest.",
            source_path="/sys/block/dm-*/dm/uuid",
        )
    return PostureCheck(
        check_id="luks",
        category="platform",
        name="Disk Encryption (LUKS)",
        status_label="Not Detected",
        variant="gray",
        value="No dm-crypt LUKS devices",
        summary="No active LUKS dm-crypt volumes detected (standard unencrypted or filesystem-level encryption).",
        source_path="/sys/block/dm-*/dm/uuid",
    )


def _check_lsm_stack() -> tuple[PostureCheck, list[str]]:
    raw = _read_text(LSM_PATH) or ""
    lsms = [x.strip() for x in raw.split(",") if x.strip()]
    has_aa = "apparmor" in lsms
    has_landlock = "landlock" in lsms
    # Bubblewrap launches use Landlock; a MAC layer (AppArmor, SELinux) is optional, never required
    variant = "green" if has_landlock else "blue"
    status = f"{len(lsms)} Active"
    chk = PostureCheck(
        check_id="lsm",
        category="kernel",
        name="Active Kernel LSM Stack",
        status_label=status,
        variant=variant,
        value=", ".join(lsms) if lsms else "none",
        summary="Linux Security Modules active in this kernel (MAC, Landlock, Yama, Lockdown, BPF).",
        guidance=(
            "Bubblewrap sandboxes use Landlock from this list when it is present. AppArmor pages appear in "
            "Blocker only when AppArmor is active here"
            + ("." if has_aa else "; it is not, so they are hidden.")
            + (" SELinux can hold limits per app: see an app's Permissions tab." if "selinux" in lsms else "")
        ),
        source_path=str(LSM_PATH),
    )
    return chk, lsms


def _check_yama_ptrace() -> PostureCheck:
    p = Path("/proc/sys/kernel/yama/ptrace_scope")
    val = _read_text(p)
    labels = {
        "0": ("Classic (0)", "amber", "Any process owned by the same user can ptrace/inspect other user processes."),
        "1": (
            "Restricted (1)",
            "green",
            "Only parent processes can ptrace children (blocks lateral credential theft).",
        ),
        "2": ("Admin-Only (2)", "green", "Only CAP_SYS_PTRACE (root) can attach ptrace."),
        "3": ("No Attach (3)", "green", "All ptrace attachment disabled until reboot."),
    }
    if val in labels:
        st, var, desc = labels[val]
        return PostureCheck(
            check_id="yama_ptrace",
            category="kernel",
            name="Yama ptrace Scope",
            status_label=st,
            variant=var,
            value=f"ptrace_scope = {val}",
            summary=desc,
            guidance="Set `kernel.yama.ptrace_scope = 1` in /etc/sysctl.d/ to protect user processes.",
            source_path=str(p),
        )
    return PostureCheck(
        check_id="yama_ptrace",
        category="kernel",
        name="Yama ptrace Scope",
        status_label="Unavailable",
        variant="gray",
        value="Yama not active",
        summary="Yama LSM is not active in this kernel.",
        source_path=str(p),
    )


def _check_unpriv_bpf() -> PostureCheck:
    p = Path("/proc/sys/kernel/unprivileged_bpf_disabled")
    val = _read_text(p)
    if val in ("1", "2"):
        return PostureCheck(
            check_id="unpriv_bpf",
            category="kernel",
            name="Unprivileged eBPF",
            status_label="Disabled",
            variant="green",
            value=f"unprivileged_bpf_disabled = {val}",
            summary="Blocks unprivileged users from loading eBPF programs (reduces kernel JIT attack surface).",
            source_path=str(p),
        )
    if val == "0":
        return PostureCheck(
            check_id="unpriv_bpf",
            category="kernel",
            name="Unprivileged eBPF",
            status_label="Allowed",
            variant="amber",
            value="unprivileged_bpf_disabled = 0",
            summary="Any local user can load eBPF programs; recommended to disable unless specifically needed.",
            guidance="Set `kernel.unprivileged_bpf_disabled = 2` in /etc/sysctl.d/.",
            source_path=str(p),
        )
    return PostureCheck(
        check_id="unpriv_bpf",
        category="kernel",
        name="Unprivileged eBPF",
        status_label="Unknown",
        variant="gray",
        value="N/A",
        summary="Sysctl not exposed by this kernel.",
        source_path=str(p),
    )


def _check_userns() -> PostureCheck:
    clone_p = Path("/proc/sys/kernel/unprivileged_userns_clone")
    max_p = Path("/proc/sys/user/max_user_namespaces")
    if userns.blocked():
        return PostureCheck(
            check_id="userns",
            category="kernel",
            name="Unprivileged User Namespaces",
            status_label="Blocked",
            variant="amber",
            value="apparmor_restrict_unprivileged_userns = 1",
            summary="This system allows them only to programs with an AppArmor profile, and Bubblewrap has none, "
            "so no sandbox starts.",
            guidance="Accept a sandbox on the Review page, or run `blockerctl apply`: either adds the profile.",
            source_path=str(userns.RESTRICTED),
        )
    clone_val = _read_text(clone_p)
    max_val = _read_text(max_p)
    if clone_val == "0" or max_val == "0":
        return PostureCheck(
            check_id="userns",
            category="kernel",
            name="Unprivileged User Namespaces",
            status_label="Disabled",
            variant="amber",
            value=f"clone={clone_val or 'N/A'}, max={max_val or 'N/A'}",
            summary="Unprivileged user namespaces are disabled — Bubblewrap and browser sandboxes cannot run.",
            guidance="Enable `kernel.unprivileged_userns_clone = 1` (and non-zero max_user_namespaces) for bwrap.",
            source_path=str(max_p),
        )
    return PostureCheck(
        check_id="userns",
        category="kernel",
        name="Unprivileged User Namespaces",
        status_label="Ready",
        variant="blue",
        value=f"max_user_namespaces = {max_val or 'enabled'}",
        summary=(
            "Available for Bubblewrap containers, Flatpak, and Chromium/Firefox sandboxes "
            "(AppArmor 4.x can restrict per-app)."
        ),
        source_path=str(max_p),
    )


def _check_aslr_and_kptr() -> list[PostureCheck]:
    out: list[PostureCheck] = []
    aslr_p = Path("/proc/sys/kernel/randomize_va_space")
    aslr = _read_text(aslr_p)
    if aslr == "2":
        out.append(
            PostureCheck(
                check_id="aslr",
                category="hardware",
                name="Address Space Randomization (ASLR)",
                status_label="Full (2)",
                variant="green",
                value="randomize_va_space = 2",
                summary="Full randomization of stack, heap, mmap, and PIE binaries.",
                source_path=str(aslr_p),
            )
        )
    elif aslr is not None:
        out.append(
            PostureCheck(
                check_id="aslr",
                category="hardware",
                name="Address Space Randomization (ASLR)",
                status_label=f"Reduced ({aslr})",
                variant="red" if aslr == "0" else "amber",
                value=f"randomize_va_space = {aslr}",
                summary="ASLR is weakened or disabled; recommended value is 2.",
                guidance="Set `kernel.randomize_va_space = 2` in /etc/sysctl.d/.",
                source_path=str(aslr_p),
            )
        )

    kptr = _read_text(Path("/proc/sys/kernel/kptr_restrict"))
    dmesg = _read_text(Path("/proc/sys/kernel/dmesg_restrict"))
    kptr_ok = kptr in ("1", "2")
    dmesg_ok = dmesg == "1"
    if kptr_ok and dmesg_ok:
        st, var = "Hardened", "green"
    elif kptr_ok or dmesg_ok:
        st, var = "Partial", "blue"
    else:
        st, var = "Exposed", "amber"
    out.append(
        PostureCheck(
            check_id="kptr_dmesg",
            category="hardware",
            name="Kernel Pointers & dmesg Access",
            status_label=st,
            variant=var,
            value=f"kptr_restrict={kptr or '?'}, dmesg_restrict={dmesg or '?'}",
            summary="Hides kernel symbol addresses and restricts kernel ring buffer reads from unprivileged users.",
            guidance="Recommended: `kernel.kptr_restrict = 2` and `kernel.dmesg_restrict = 1`.",
            source_path="/proc/sys/kernel/kptr_restrict",
        )
    )
    return out


def _check_cpu_vulns() -> PostureCheck:
    mitigated = 0
    not_affected = 0
    vulnerable: list[str] = []
    if CPU_VULN_DIR.is_dir():
        with contextlib.suppress(OSError):
            for entry in sorted(CPU_VULN_DIR.iterdir(), key=lambda p: p.name):
                if not entry.is_file():
                    continue
                txt = (_read_text(entry) or "").lower()
                if txt.startswith("vulnerable"):
                    vulnerable.append(entry.name)
                elif txt.startswith("not affected"):
                    not_affected += 1
                elif txt:
                    mitigated += 1

    total = mitigated + not_affected + len(vulnerable)
    if total == 0:
        return PostureCheck(
            check_id="cpu_vulns",
            category="hardware",
            name="CPU Speculative Mitigations",
            status_label="Unavailable",
            variant="gray",
            value="N/A",
            summary="Kernel did not expose /sys/devices/system/cpu/vulnerabilities/.",
            source_path=str(CPU_VULN_DIR),
        )
    if vulnerable:
        return PostureCheck(
            check_id="cpu_vulns",
            category="hardware",
            name="CPU Speculative Mitigations",
            status_label=f"{len(vulnerable)} Vulnerable",
            variant="amber",
            value=f"{mitigated} mitigated, {not_affected} N/A, {len(vulnerable)} vulnerable",
            summary=f"Unmitigated CPU advisories: {', '.join(vulnerable[:6])}.",
            guidance=(
                "Check kernel cmdline (avoid `mitigations=off`) and ensure linux-firmware/microcode is up to date."
            ),
            source_path=str(CPU_VULN_DIR),
        )
    return PostureCheck(
        check_id="cpu_vulns",
        category="hardware",
        name="CPU Speculative Mitigations",
        status_label="Mitigated",
        variant="green",
        value=f"{mitigated} mitigated, {not_affected} not affected",
        summary="All kernel-tracked CPU side-channel advisories are mitigated or not applicable to this CPU.",
        source_path=str(CPU_VULN_DIR),
    )


_MOD_REJECT_RE = re.compile(
    r"\b([A-Za-z0-9_-]{2,32}):\s*(?:module verification failed|loading out-of-tree module|Loading of unsigned module)",
    re.IGNORECASE,
)
_MOD_KEY_RE = re.compile(
    r"(?:Loading of unsigned module|PKCS#7 signature not signed with a trusted key|"
    r"module verification failed|Required key not available|Lockdown:\s*[^\n]+)",
    re.IGNORECASE,
)


def parse_kernel_security_events(lines: list[str]) -> tuple[list[str], list[str]]:
    """Extract rejected/unsigned kernel module names and deduplicated Lockdown/signature audit lines."""
    rejected_mods: set[str] = set()
    events: list[str] = []
    seen_events: set[str] = set()

    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("--"):
            continue
        mm = _MOD_REJECT_RE.search(line)
        if mm:
            mod = mm.group(1)
            if mod.lower() not in {"kernel", "systemd-udevd", "modprobe"}:
                rejected_mods.add(mod)
        km = _MOD_KEY_RE.search(line)
        if km:
            snippet = km.group(0).strip()
            if mm:
                snippet = f"{mm.group(1)}: {snippet}"
            if snippet not in seen_events:
                seen_events.add(snippet)
                events.append(snippet[:140])
                if len(events) >= 6:
                    break
    return sorted(rejected_mods), events


def _check_kernel_security_audit() -> PostureCheck:
    """Scan current boot kernel journal for Kernel Lockdown denials and rejected unsigned modules."""
    dmesg_restrict = _read_text(Path("/proc/sys/kernel/dmesg_restrict"))
    lines: list[str] = []
    ran_ok = False
    if shutil.which("journalctl"):
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            res = subprocess.run(
                [
                    "journalctl",
                    "-k",
                    "-b",
                    "--no-pager",
                    "-n",
                    "120",
                    "-g",
                    "Lockdown:|PKCS#7|module verification failed|Loading of unsigned module|Required key not available",
                ],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if res.returncode == 0:
                ran_ok = True
                lines = [ln for ln in res.stdout.splitlines() if ln.strip() and not ln.startswith("--")]

    rejected_mods, events = parse_kernel_security_events(lines)
    if events:
        if rejected_mods:
            mods_str = ", ".join(rejected_mods[:4])
            return PostureCheck(
                check_id="kernel_audit",
                category="kernel",
                name="Kernel Security & Module Audit",
                status_label=count(len(events), "event").capitalize(),
                variant="amber",
                value=f"Rejected: {mods_str}",
                summary=(
                    "This boot the kernel rejected unsigned modules or blocked a Lockdown action: "
                    + " | ".join(events[:2])
                ),
                guidance=(
                    f"Unsigned or DKMS modules ({mods_str}) were rejected under Lockdown or module.sig_enforce. "
                    f"To silence log spam on this kernel only without uninstalling the driver, add "
                    f"`module_blacklist={rejected_mods[0]}` to this kernel's bootloader entry."
                ),
                source_path="journalctl -k -b",
            )
        return PostureCheck(
            check_id="kernel_audit",
            category="kernel",
            name="Kernel Security & Module Audit",
            status_label=count(len(events), "event").capitalize(),
            variant="amber",
            value=count(len(events), "Lockdown or signature event"),
            summary=f"Kernel security audit events logged this boot: {' | '.join(events[:2])}",
            guidance="Inspect full details with `sudo journalctl -k -b -g 'Lockdown:|PKCS#7|module verification'`.",
            source_path="journalctl -k -b",
        )

    if dmesg_restrict == "1" and not ran_ok:
        return PostureCheck(
            check_id="kernel_audit",
            category="kernel",
            name="Kernel Security & Module Audit",
            status_label="Restricted",
            variant="blue",
            value="dmesg_restrict = 1 (needs journal/root)",
            summary=(
                "Kernel ring buffer is restricted from unprivileged users (dmesg_restrict=1). "
                "Unsigned DKMS module rejections or Lockdown denials are hidden from unprivileged scans."
            ),
            guidance=(
                "Run `sudo journalctl -k -b -g 'Lockdown:|PKCS#7|module verification|unsigned module'` to inspect. "
                "To silence an unsigned module on one kernel only, add `module_blacklist=<mod>` to its boot entry."
            ),
            source_path="journalctl -k -b",
        )

    return PostureCheck(
        check_id="kernel_audit",
        category="kernel",
        name="Kernel Security & Module Audit",
        status_label="Clean",
        variant="green",
        value="0 rejected modules / denials",
        summary="No unsigned kernel module rejections or Kernel Lockdown denials observed in this boot.",
        source_path="journalctl -k -b",
    )


def _kwin_unasked_input(kwinrc: Path) -> list[str]:
    """Programs KWin lets control the mouse and keyboard without asking (System Settings, Legacy X11 Apps)."""
    cfg = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
    with contextlib.suppress(OSError, configparser.Error):
        cfg.read(kwinrc, encoding="utf-8")
    if cfg.get("Xwayland", "XwaylandEisNoPrompt", fallback="").lower() == "true":
        return [tr("every X11 app")]
    return [n.strip() for n in cfg.get("Xwayland", "XwaylandEisNoPromptApps", fallback="").split(",") if n.strip()]


def _forget_command(table: str, resource_id: str) -> str:
    """The command that deletes one entry of the portal permission store."""
    if shutil.which("flatpak"):
        return f"flatpak permission-remove {table} {resource_id}"
    iface = "org.freedesktop.impl.portal.PermissionStore"
    return f"busctl --user call {iface} /{iface.replace('.', '/')} {iface} Delete ss {table} {resource_id}"


def _check_screen_access(kwinrc: Path = KWINRC) -> list[PostureCheck]:
    """Whether the desktop lets apps capture the screen or fake input without asking, and who else may."""
    from blocker.backends import screen_grants, wayland_context
    from blocker.backends.portal_intel import scan_all_portal_grants

    session = os.environ.get("XDG_SESSION_TYPE", "").lower()
    desktop = wayland_context.look()
    if desktop is None and session != "x11":
        return []  # no desktop here to say anything about
    grants = [g for g in scan_all_portal_grants() if g.table == "screencast"]
    notes = []
    if names := sorted({g.app_id for g in grants if g.app_id}, key=str.lower):
        notes.append(tr("Allowed to share the screen again without asking: {apps}.").format(apps=", ".join(names)))
    guidance = ""
    if unnamed := [g for g in grants if not g.app_id]:
        what = screen_grants.describe(unnamed[0].scope) or tr("the screen")
        guidance = tr("A program your desktop couldn't name may capture {what}. To take that back, run: {command}")
        guidance = guidance.format(what=what, command=_forget_command("screencast", unnamed[0].resource_id))
    if desktop is not None and (free := _kwin_unasked_input(kwinrc)):
        notes.append(tr("May control mouse and keyboard without asking: {apps}.").format(apps=", ".join(free)))
    extra = " ".join(notes)
    common = {"check_id": "screen_access", "category": "platform", "name": tr("Screen Capture & Fake Input")}
    if desktop is None:
        return [
            PostureCheck(
                **common,
                status_label="Open",
                variant="amber",
                value="X11 session",
                summary=tr("On X11 every app can see all windows and read or fake all input."),
                guidance=tr("A Wayland session keeps apps apart."),
            )
        ]
    if desktop.powers & {wayland_context.CAPTURE, wayland_context.INPUT}:
        summary = tr(
            "Your desktop offers screen capture and fake input to every app that isn't in a sandbox, without asking."
        )
        if desktop.can_tag:
            summary += " " + tr("Flatpaks and apps in a Blocker sandbox have to ask.")
        return [
            PostureCheck(
                **common,
                status_label="Open",
                variant="amber",
                value=tr("Apps outside a sandbox don't have to ask"),
                summary=f"{summary} {extra}".strip(),
                guidance=guidance,
            )
        ]
    return [
        PostureCheck(
            **common,
            status_label="Asks First",
            variant="green",
            value=tr("Apps have to ask"),
            summary=" ".join(
                [tr("Your desktop asks you before an app may capture the screen or control input."), *notes]
            ),
            guidance=guidance,
        )
    ]


def collect_system_posture() -> SystemPostureReport:
    """Scan host UEFI, TPM2, Kernel Lockdown, IOMMU, LSMs, LUKS, sysctls, and CPU mitigations."""
    sb_chk, boot_mode, sb_state, sb_var = _check_secure_boot()
    tpm_chk, tpm_state, tpm_var = _check_tpm()
    lock_chk, lock_state, lock_var = _check_lockdown()
    iommu_chk = _check_iommu()
    luks_chk = _check_luks()
    lsm_chk, lsms = _check_lsm_stack()
    yama_chk = _check_yama_ptrace()
    bpf_chk = _check_unpriv_bpf()
    userns_chk = _check_userns()
    mem_chks = _check_aslr_and_kptr()
    audit_chk = _check_kernel_security_audit()
    cpu_chk = _check_cpu_vulns()

    checks = [
        sb_chk,
        tpm_chk,
        lock_chk,
        iommu_chk,
        luks_chk,
        lsm_chk,
        yama_chk,
        bpf_chk,
        userns_chk,
        *mem_chks,
        audit_chk,
        cpu_chk,
        *_check_screen_access(),
    ]
    return SystemPostureReport(
        kernel_release=platform.release(),
        distro_name=_read_distro_name(),
        boot_mode=boot_mode,
        secure_boot_state=sb_state,
        secure_boot_variant=sb_var,
        tpm_state=tpm_state,
        tpm_variant=tpm_var,
        lockdown_state=lock_state,
        lockdown_variant=lock_var,
        lsm_list=lsms,
        checks=checks,
    )
