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
            f"# System Security ({self.distro_name} · Kernel {self.kernel_release})",
            f"Boot: {self.boot_mode} | Secure Boot: {self.secure_boot_state} | "
            f"TPM: {self.tpm_state} | Lockdown: {self.lockdown_state}",
            f"Active LSMs: {', '.join(self.lsm_list) if self.lsm_list else 'none'}",
            "",
        ]
        for c in self.checks:
            lines.append(f"- **{c.name}**: {c.status_label} ({c.value}). {c.summary}")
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
            name=tr("Secure Boot"),
            status_label=tr("No UEFI"),
            variant="amber",
            value="No /sys/firmware/efi",
            summary=tr("The computer started in the old BIOS mode, which has no Secure Boot."),
            guidance=tr(
                "Switch it to UEFI in the firmware's settings. An installed system may need its boot "
                "loader set up again for that."
            ),
            source_path="/sys/firmware/efi",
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
            name=tr("Secure Boot"),
            status_label=tr("Enabled"),
            variant="green",
            value="Enforcing (User Mode)",
            summary=tr("Only a boot loader and kernel signed with keys the firmware knows can start."),
            guidance=tr("On Arch and CachyOS, sbctl or limine-enroll-config look after the keys."),
            source_path=str(SECURE_BOOT_VAR),
        )
        return chk, "UEFI", "Enabled", "green"

    if sm_on is True:
        chk = PostureCheck(
            check_id="secure_boot",
            category="platform",
            name=tr("Secure Boot"),
            status_label=tr("Set-Up Mode"),
            variant="amber",
            value="Setup Mode (keys not enrolled)",
            summary=tr("The firmware is waiting for keys and checks nothing yet."),
            guidance=(
                tr("On Arch and CachyOS: `sbctl create-keys && sbctl enroll-keys -m`, then sign the boot files.")
            ),
            source_path=str(SETUP_MODE_VAR),
        )
        return chk, "UEFI", "Setup Mode", "amber"

    if sb_on is False:
        chk = PostureCheck(
            check_id="secure_boot",
            category="platform",
            name=tr("Secure Boot"),
            status_label=tr("Disabled"),
            variant="amber",
            value="Off",
            summary=tr(
                "Anything can start in place of your boot loader and kernel. Some games' anti-cheat needs it on."
            ),
            guidance=(
                tr(
                    "Turn it on in the firmware's settings. On Arch, sign the kernel and boot loader "
                    "first, with `sbctl` for example."
                )
            ),
            source_path=str(SECURE_BOOT_VAR),
        )
        return chk, "UEFI", "Disabled", "amber"

    chk = PostureCheck(
        check_id="secure_boot",
        category="platform",
        name=tr("Secure Boot"),
        status_label=tr("Unknown"),
        variant="gray",
        value="efivars unreadable",
        summary=tr("The firmware's answer could not be read."),
        source_path=str(SECURE_BOOT_VAR),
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
            name=tr("TPM"),
            status_label=tr("Active"),
            variant="green",
            value="TPM 2.0" + (" (/dev/tpmrm0)" if has_rm else ""),
            summary=tr(
                "It can keep keys, to unlock an encrypted disk for example, and vouch for how the system started."
            ),
            guidance=tr("`systemd-cryptenroll --tpm2-device=auto` lets it unlock an encrypted disk."),
            source_path=str(tpm0 / "tpm_version_major"),
        )
        return chk, "TPM 2.0", "green"
    if ver == "1":
        chk = PostureCheck(
            check_id="tpm2",
            category="platform",
            name=tr("TPM"),
            status_label=tr("Only TPM 1.2"),
            variant="amber",
            value="TPM 1.2",
            summary=tr("Most of what uses a TPM today needs version 2.0."),
            guidance=tr("Look for fTPM (AMD) or PTT (Intel) in the firmware's settings."),
            source_path=str(tpm0 / "tpm_version_major"),
        )
        return chk, "TPM 1.2", "amber"
    chk = PostureCheck(
        check_id="tpm2",
        category="platform",
        name=tr("TPM"),
        status_label=tr("None Found"),
        variant="amber",
        value="None",
        summary=tr("Nothing here can keep keys apart from the rest of the system."),
        guidance=tr("Look for fTPM (AMD) or PTT (Intel) in the firmware's settings."),
        source_path=str(TPM_CLASS_DIR),
    )
    return chk, "Not Detected", "amber"


def _check_lockdown() -> tuple[PostureCheck, str, str]:
    raw = _read_text(LOCKDOWN_PATH)
    mode = parse_lockdown_text(raw) if raw else "unavailable"
    if mode in ("integrity", "confidentiality"):
        chk = PostureCheck(
            check_id="lockdown",
            category="platform",
            name=tr("Kernel lockdown"),
            status_label=mode.capitalize(),
            variant="green",
            value=mode,
            summary=(
                tr("Not even root can change the running kernel or load modules nobody signed.")
                if mode == "integrity"
                else tr("The strictest mode: not even root can change the running kernel or read its memory.")
            ),
            guidance=(tr("The strictest mode, confidentiality, also stops the network monitor. Most use integrity.")),
            source_path=str(LOCKDOWN_PATH),
        )
        return chk, mode.capitalize(), "green"

    if mode == "none":
        chk = PostureCheck(
            check_id="lockdown",
            category="platform",
            name=tr("Kernel lockdown"),
            status_label=tr("None"),
            variant="amber",
            value="none (unlocked)",
            summary=tr("Whoever becomes root can also change the running kernel."),
            guidance=(
                tr(
                    "Many kernels turn it on with Secure Boot. Otherwise add `lockdown=integrity` to "
                    "the kernel's command line."
                )
            ),
            source_path=str(LOCKDOWN_PATH),
        )
        return chk, "None", "amber"

    chk = PostureCheck(
        check_id="lockdown",
        category="platform",
        name=tr("Kernel lockdown"),
        status_label=tr("Unavailable"),
        variant="gray",
        value="not enabled in kernel",
        summary=tr("This kernel doesn't have it."),
        source_path=str(LOCKDOWN_PATH),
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
            name=tr("Memory protection from devices"),
            status_label=tr("Active"),
            variant="green",
            value=f"{groups} IOMMU groups",
            summary=(tr("Devices, also those plugged in over Thunderbolt, only reach memory meant for them.")),
            source_path=str(IOMMU_GROUPS_DIR),
        )
    return PostureCheck(
        check_id="iommu",
        category="platform",
        name=tr("Memory protection from devices"),
        status_label=tr("Inactive"),
        variant="amber",
        value="0 groups",
        summary=tr("A device, also one plugged in over Thunderbolt, can read all memory."),
        guidance=tr("Turn on IOMMU (VT-d for Intel, AMD-Vi for AMD) in the firmware's settings."),
        source_path=str(IOMMU_GROUPS_DIR),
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
            name=tr("Disk encryption"),
            status_label=tr("Active"),
            variant="green",
            value=", ".join(luks_vols[:3]),
            summary=tr("Whoever takes the disk can't read what is encrypted."),
            source_path="/sys/block/dm-*/dm/uuid",
        )
    return PostureCheck(
        check_id="luks",
        category="platform",
        name=tr("Disk encryption"),
        status_label=tr("None Found"),
        variant="gray",
        value="No dm-crypt LUKS devices",
        summary=tr(
            "Whoever takes the disk can read it, unless a file system encrypts by itself, which isn't checked here."
        ),
        source_path="/sys/block/dm-*/dm/uuid",
    )


def _check_lsm_stack() -> tuple[PostureCheck, list[str]]:
    raw = _read_text(LSM_PATH) or ""
    lsms = [x.strip() for x in raw.split(",") if x.strip()]
    has_aa = "apparmor" in lsms
    has_landlock = "landlock" in lsms
    # Bubblewrap launches use Landlock; a MAC layer (AppArmor, SELinux) is optional, never required
    variant = "green" if has_landlock else "blue"
    status = tr("{n} Active").format(n=len(lsms))
    chk = PostureCheck(
        check_id="lsm",
        category="kernel",
        name=tr("Security modules"),
        status_label=status,
        variant=variant,
        value=", ".join(lsms) if lsms else "none",
        summary=tr("What this kernel has to limit programs."),
        guidance=" ".join(
            [
                tr("Sandboxes use Landlock where it is there."),
                *([tr("AppArmor can hold limits too, on its own page.")] if has_aa else []),
                *([tr("SELinux can hold limits too, on an app's Permissions tab.")] if "selinux" in lsms else []),
            ]
        ),
        source_path=str(LSM_PATH),
    )
    return chk, lsms


def _check_yama_ptrace() -> PostureCheck:
    p = Path("/proc/sys/kernel/yama/ptrace_scope")
    val = _read_text(p)
    labels = {
        "0": (tr("Allowed"), "amber", tr("Any of your apps can read what another has in memory, passwords included.")),
        "1": (
            tr("Only Its Own"),
            "green",
            tr("A program can only look into those it started itself, not into your other apps."),
        ),
        "2": (tr("Only Root"), "green", tr("Only an administrator can look into other programs.")),
        "3": (tr("Nobody"), "green", tr("Nobody can look into other programs until the computer restarts.")),
    }
    if val in labels:
        st, var, desc = labels[val]
        return PostureCheck(
            check_id="yama_ptrace",
            category="kernel",
            name=tr("Looking into other processes"),
            status_label=st,
            variant=var,
            value=f"ptrace_scope = {val}",
            summary=desc,
            guidance=tr(
                "`kernel.yama.ptrace_scope = 1` in /etc/sysctl.d/ keeps apps from reading each other's memory."
            ),
            source_path=str(p),
        )
    return PostureCheck(
        check_id="yama_ptrace",
        category="kernel",
        name=tr("Looking into other processes"),
        status_label=tr("Unavailable"),
        variant="gray",
        value="Yama not active",
        summary=tr("This kernel doesn't have Yama, which limits it."),
        source_path=str(p),
    )


def _check_unpriv_bpf() -> PostureCheck:
    p = Path("/proc/sys/kernel/unprivileged_bpf_disabled")
    val = _read_text(p)
    if val in ("1", "2"):
        return PostureCheck(
            check_id="unpriv_bpf",
            category="kernel",
            name=tr("eBPF for everyone"),
            status_label=tr("Disabled"),
            variant="green",
            value=f"unprivileged_bpf_disabled = {val}",
            summary=tr("Only administrators can load eBPF programs into the kernel."),
            source_path=str(p),
        )
    if val == "0":
        return PostureCheck(
            check_id="unpriv_bpf",
            category="kernel",
            name=tr("eBPF for everyone"),
            status_label=tr("Allowed"),
            variant="amber",
            value="unprivileged_bpf_disabled = 0",
            summary=tr("Any program can load eBPF programs into the kernel, which was a way in more than once."),
            guidance=tr("Put `kernel.unprivileged_bpf_disabled = 2` in /etc/sysctl.d/."),
            source_path=str(p),
        )
    return PostureCheck(
        check_id="unpriv_bpf",
        category="kernel",
        name=tr("eBPF for everyone"),
        status_label=tr("Unknown"),
        variant="gray",
        value="N/A",
        summary=tr("This kernel doesn't say."),
        source_path=str(p),
    )


def _check_userns() -> PostureCheck:
    clone_p = Path("/proc/sys/kernel/unprivileged_userns_clone")
    max_p = Path("/proc/sys/user/max_user_namespaces")
    if userns.blocked():
        return PostureCheck(
            check_id="userns",
            category="kernel",
            name=tr("User namespaces"),
            status_label=tr("Blocked"),
            variant="amber",
            value="apparmor_restrict_unprivileged_userns = 1",
            summary=tr(
                "This system allows them only to programs with an AppArmor profile. Bubblewrap has "
                "none, so no sandbox starts."
            ),
            guidance=tr("Accept a sandbox on the Review page, or run `blockerctl apply`: either adds the profile."),
            source_path=str(userns.RESTRICTED),
        )
    clone_val = _read_text(clone_p)
    max_val = _read_text(max_p)
    if clone_val == "0" or max_val == "0":
        return PostureCheck(
            check_id="userns",
            category="kernel",
            name=tr("User namespaces"),
            status_label=tr("Disabled"),
            variant="amber",
            value=f"clone={clone_val or 'N/A'}, max={max_val or 'N/A'}",
            summary=tr("Sandboxes need them: neither Blocker's nor a browser's can start."),
            guidance=tr(
                "Set `kernel.unprivileged_userns_clone = 1` and `user.max_user_namespaces` above 0 in /etc/sysctl.d/."
            ),
            source_path=str(max_p),
        )
    return PostureCheck(
        check_id="userns",
        category="kernel",
        name=tr("User namespaces"),
        status_label=tr("Ready"),
        variant="blue",
        value=f"max_user_namespaces = {max_val or 'enabled'}",
        summary=(tr("Sandboxes are made with them: Blocker's, Flatpak's and those of browsers.")),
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
                name=tr("Memory layout at random (ASLR)"),
                status_label=tr("Full (2)"),
                variant="green",
                value="randomize_va_space = 2",
                summary=tr(
                    "Programs lie somewhere else in memory at each start, which makes flaws in them harder to use."
                ),
                source_path=str(aslr_p),
            )
        )
    elif aslr is not None:
        out.append(
            PostureCheck(
                check_id="aslr",
                category="hardware",
                name=tr("Memory layout at random (ASLR)"),
                status_label=tr("Weakened"),
                variant="red" if aslr == "0" else "amber",
                value=f"randomize_va_space = {aslr}",
                summary=tr(
                    "Programs lie at places in memory that can be foreseen, which makes flaws in them easier to use."
                ),
                guidance=tr("Put `kernel.randomize_va_space = 2` in /etc/sysctl.d/."),
                source_path=str(aslr_p),
            )
        )

    kptr = _read_text(Path("/proc/sys/kernel/kptr_restrict"))
    dmesg = _read_text(Path("/proc/sys/kernel/dmesg_restrict"))
    kptr_ok = kptr in ("1", "2")
    dmesg_ok = dmesg == "1"
    if kptr_ok and dmesg_ok:
        st, var = tr("Closed"), "green"
    elif kptr_ok or dmesg_ok:
        st, var = tr("Partly"), "blue"
    else:
        st, var = tr("Open"), "amber"
    out.append(
        PostureCheck(
            check_id="kptr_dmesg",
            category="hardware",
            name=tr("Kernel log and addresses"),
            status_label=st,
            variant=var,
            value=f"kptr_restrict={kptr or '?'}, dmesg_restrict={dmesg or '?'}",
            summary=tr(
                "Whether programs can read the kernel's log and where it lies in memory, which helps an attack on it."
            ),
            guidance=tr(
                "`kernel.kptr_restrict = 2` and `kernel.dmesg_restrict = 1` in /etc/sysctl.d/ keep both to root."
            ),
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
            name=tr("Processor flaws"),
            status_label=tr("Unavailable"),
            variant="gray",
            value="N/A",
            summary=tr("This kernel doesn't say."),
            source_path=str(CPU_VULN_DIR),
        )
    if vulnerable:
        return PostureCheck(
            check_id="cpu_vulns",
            category="hardware",
            name=tr("Processor flaws"),
            status_label=tr("{n} Open").format(n=len(vulnerable)),
            variant="amber",
            value=f"{mitigated} mitigated, {not_affected} N/A, {len(vulnerable)} vulnerable",
            summary=tr("The kernel doesn't work around these: {names}.").format(names=", ".join(vulnerable[:6])),
            guidance=(
                tr("Look for `mitigations=off` on the kernel's command line, and update the processor's microcode.")
            ),
            source_path=str(CPU_VULN_DIR),
        )
    return PostureCheck(
        check_id="cpu_vulns",
        category="hardware",
        name=tr("Processor flaws"),
        status_label=tr("Mitigated"),
        variant="green",
        value=f"{mitigated} mitigated, {not_affected} not affected",
        summary=tr("The kernel works around every flaw of this processor that it knows."),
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
                name=tr("Refused kernel modules"),
                status_label=count(len(events), "event").capitalize(),
                variant="amber",
                value=f"Rejected: {mods_str}",
                summary=tr("Since the computer started, the kernel refused modules nobody signed: {events}").format(
                    events=" | ".join(events[:2])
                ),
                guidance=tr(
                    "Sign {modules} to use them. To stop them being tried with this kernel, add "
                    "`module_blacklist={first}` to its boot entry."
                ).format(modules=mods_str, first=rejected_mods[0]),
                source_path="journalctl -k -b",
            )
        return PostureCheck(
            check_id="kernel_audit",
            category="kernel",
            name=tr("Refused kernel modules"),
            status_label=count(len(events), "event").capitalize(),
            variant="amber",
            value=count(len(events), "Lockdown or signature event"),
            summary=tr("The kernel's log since the computer started: {events}").format(events=" | ".join(events[:2])),
            guidance=tr("`sudo journalctl -k -b -g 'Lockdown:|PKCS#7|module verification'` shows all of it."),
            source_path="journalctl -k -b",
        )

    if dmesg_restrict == "1" and not ran_ok:
        return PostureCheck(
            check_id="kernel_audit",
            category="kernel",
            name=tr("Refused kernel modules"),
            status_label=tr("Restricted"),
            variant="blue",
            value="dmesg_restrict = 1 (needs journal/root)",
            summary=(
                tr(
                    "Only an administrator can read the kernel's log here, so Blocker can't tell "
                    "whether it refused a module."
                )
            ),
            guidance=(
                tr("`sudo journalctl -k -b -g 'Lockdown:|PKCS#7|module verification|unsigned module'` shows it.")
            ),
            source_path="journalctl -k -b",
        )

    return PostureCheck(
        check_id="kernel_audit",
        category="kernel",
        name=tr("Refused kernel modules"),
        status_label=tr("None"),
        variant="green",
        value="0 rejected modules / denials",
        summary=tr("The kernel refused no module since the computer started."),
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
                status_label=tr("Open"),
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
                status_label=tr("Open"),
                variant="amber",
                value=tr("Apps outside a sandbox don't have to ask"),
                summary=f"{summary} {extra}".strip(),
                guidance=guidance,
            )
        ]
    return [
        PostureCheck(
            **common,
            status_label=tr("Asks First"),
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
