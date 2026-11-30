#!/usr/bin/env bash
# Blocker: build and install the Arch/CachyOS package.
#
#   ./install.sh               build + install the package (sudo)
#   ./install.sh --uninstall   remove the package (saved bwrap configs kept)
#
# Working on the code instead? `just dev`, then `just run`.
set -euo pipefail

DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
PKG=blocker

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
ok()   { printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }
fail() { printf '  \033[31m✗\033[0m %s\n' "$*"; exit 1; }

mode=install
case "${1:-}" in
    --uninstall) mode=uninstall ;;
    "") ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) fail "unknown option $1 (try --help)" ;;
esac

command -v pacman >/dev/null || fail "this installer is for Arch Linux / CachyOS (pacman)"

if [[ $mode == uninstall ]]; then
    bold "Uninstalling"
    if pacman -Qq "$PKG" >/dev/null 2>&1; then
        sudo pacman -R --noconfirm "$PKG" && ok "package removed"
    else
        warn "$PKG is not installed"
    fi
    echo "  Bubblewrap profiles kept in ~/.config/blocker, sandbox homes in ~/.local/share/blocker."
    exit 0
fi

bold "Building the package"
command -v makepkg >/dev/null || fail "makepkg not found (pacman -S base-devel)"
cd "$DIR/packaging/arch"
rm -f ./*.pkg.tar.* ./blocker-*.tar.gz
./make-source.sh >/dev/null
makepkg -sf --cleanbuild --noconfirm --needed 2>&1 | sed 's/^/    /'
pkgfile=$(ls -t ./"$PKG"-*.pkg.tar.* 2>/dev/null | grep -v -- '-debug-' | head -1)
[[ -n $pkgfile ]] || fail "makepkg didn't produce a package"
ok "built $(basename "$pkgfile")"

bold "Installing"
sudo pacman -U --noconfirm "$pkgfile" | sed 's/^/    /'
ok "installed $(pacman -Q "$PKG")"

command -v gtk-update-icon-cache >/dev/null && \
    sudo gtk-update-icon-cache -q -f -t /usr/share/icons/hicolor 2>/dev/null || true
command -v kbuildsycoca6 >/dev/null && kbuildsycoca6 --noincremental >/dev/null 2>&1 || true
if [[ -f /etc/apparmor.d/blocker ]] && command -v apparmor_parser >/dev/null; then
    sudo apparmor_parser -r /etc/apparmor.d/blocker >/dev/null 2>&1 && ok "loaded AppArmor profile for blocker" || true
fi

bold "Done"
echo "  Open \"Blocker\" from the application launcher or run \`blocker\`."
