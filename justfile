# SPDX-License-Identifier: MIT
#
# Building, testing and packaging Blocker. CI runs these same recipes, so
# what passes here is what passes there.
#
#   just          list the recipes
#   just dev      venv for the rest (uv, on top of the system PySide6)
#   just check    lint, format, bandit, unit tests and offscreen check-install
#
# Package recipes (deb, rpm, arch) build in a container or on that distro;
# CI runs them in Debian, Fedora and Arch containers.

python := env_var_or_default("PYTHON", ".venv/bin/python")
version := `sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml | head -n1`
sudo := if `id -u` == "0" { "" } else { "sudo" }

# List the recipes
default:
    @just --list --unsorted

# ---- develop -------------------------------------------------------------

# Dev venv on top of the system PySide6, editable install + dev tools
dev:
    test -x {{ python }} || uv venv --system-site-packages --python /usr/bin/python3 .venv
    @{{ python }} -c "import PySide6" 2>/dev/null || { echo "PySide6 missing: install it from the distribution (pacman: pyside6, apt: python3-pyside6.qtwidgets)"; exit 1; }
    uv pip install --python {{ python }} --no-deps -e .
    uv pip install --python {{ python }} --group dev

# Run Blocker from the source tree
run *args:
    {{ python }} -m blocker {{ args }}

# Apply ruff fixes and formatting
fmt:
    {{ python }} -m ruff check --fix .
    {{ python }} -m ruff format .

# ---- checks: CI's test job runs these ------------------------------------

# Lint and format check (ruff)
lint:
    {{ python }} -m ruff check .
    {{ python }} -m ruff format --check .

# Security scan (bandit)
security:
    {{ python }} -m bandit -q -c pyproject.toml -r blocker

# Offline unit tests
test:
    QT_QPA_PLATFORM=offscreen {{ python }} -m pytest -q -p no:cacheprovider

# What the Blocker that runs here costs while nobody uses it (its limits are in tools/vm)
idle seconds="60":
    @/usr/bin/python3 tools/idle.py {{ seconds }}

# Add what is new to the record of what 1.x keeps (docs/stable.md); refuses when something is gone
record-stable:
    BLOCKER_RECORD_STABLE=1 {{ python }} -m pytest -q -p no:cacheprovider tests/test_stable.py -k nothing_others_go_by

# Every module imports (the core without Qt too) and MainWindow builds offscreen
check-install:
    {{ python }} -m blocker check-install

# The core under Blocker's own AppArmor profile: a tool the profile forgets fails only there (root; loads the profile)
confined:
    {{ sudo }} apparmor_parser -r -T packaging/apparmor/blocker
    aa-exec -p blocker -- /usr/bin/python3 -m blocker networks --json | /usr/bin/python3 -c 'import json, sys; sys.exit(0 if json.load(sys.stdin)["interfaces"] else "no networks seen under the profile")'
    aa-exec -p blocker -- /usr/bin/python3 -m blocker status > /dev/null || test $? -le 3
    aa-exec -p blocker -- /usr/bin/python3 -m blocker risk > /dev/null
    aa-exec -p blocker -- /usr/bin/python3 -m blocker gone > /dev/null

# Everything that must pass before a change goes in (CI's test job)
check: lint security test check-install

# Translation template po/blocker.pot from every tr(), trn() and N_() in the code
pot:
    {{ python }} packaging/i18n.py pot

# Compile po/<lang>.po into blocker/locale/ (commit the .mo files with the .po)
mo:
    {{ python }} packaging/i18n.py mo

# ---- packages: CI's deb, rpm and arch jobs run these ---------------------

# Debian/Ubuntu package in target/debian/
deb:
    packaging/debian/build.sh

# lintian on the .deb
deb-lint:
    lintian --fail-on warning --suppress-tags initial-upload-closes-no-bugs target/debian/*.deb

# Install blocker-core alone, then the app; check each loads; remove and purge (root; for a container or VM)
deb-smoke:
    ! dpkg-deb -f target/debian/blocker-core_*.deb Depends | grep -i pyside
    {{ sudo }} apt-get install -y ./target/debian/blocker-core_*.deb
    test ! -e /usr/bin/blocker
    blockerctl check-install
    {{ sudo }} apt-get install -y ./target/debian/blocker_*.deb
    blocker version
    blocker check-install
    {{ sudo }} apt-get purge -y blocker
    test ! -e /usr/bin/blocker
    blockerctl check-install
    {{ sudo }} apt-get purge -y blocker-core
    test ! -e /usr/bin/blockerctl

# Fedora .src.rpm and .rpm in target/rpm/
rpm:
    packaging/rpm/build.sh

# Only the .src.rpm, for COPR or mock
srpm:
    packaging/rpm/build.sh --srpm

# rpmlint on the packages
rpm-lint:
    rpmlint -r packaging/rpm/blocker.rpmlintrc target/rpm/RPMS/*/*.rpm target/rpm/SRPMS/*.rpm

# Install blocker-core alone, then the app; check each loads; remove them (root; for a container or VM).
# rpm -e, not dnf remove: dnf would also remove firewalld and ipset, whose scriptlets fail without systemd.
rpm-smoke:
    ! rpm -qp --requires target/rpm/RPMS/*/blocker-core-[0-9]*.rpm | grep -i pyside
    {{ sudo }} dnf -y install target/rpm/RPMS/*/blocker-core-[0-9]*.rpm
    test ! -e /usr/bin/blocker
    blockerctl check-install
    {{ sudo }} dnf -y install target/rpm/RPMS/*/blocker-[0-9]*.rpm
    blocker version
    blocker check-install
    {{ sudo }} dnf -y remove blocker
    test ! -e /usr/bin/blocker
    blockerctl check-install
    {{ sudo }} rpm -e blocker-core
    test ! -e /usr/bin/blockerctl

# README screenshots from a fixed demo machine (never this one's apps, user or network)
screenshots:
    {{ python }} tools/screenshots.py

# Arch/CachyOS package in packaging/arch/ (makepkg; not as root)
arch:
    cd packaging/arch && rm -f ./*.pkg.tar.* ./blocker-*.tar.gz && ./make-source.sh && makepkg -sf --cleanbuild --noconfirm

# Install blocker-core alone, then the app; check each loads; remove them (root; for a container or VM)
arch-smoke:
    ! pacman -Qip packaging/arch/blocker-core-{{ version }}-*.pkg.tar.zst | grep -i pyside
    {{ sudo }} pacman -U --noconfirm packaging/arch/blocker-core-{{ version }}-*.pkg.tar.zst
    test ! -e /usr/bin/blocker
    blockerctl --check-install
    {{ sudo }} pacman -U --noconfirm packaging/arch/blocker-{{ version }}-*.pkg.tar.zst
    blocker --version
    blocker --check-install
    {{ sudo }} pacman -R --noconfirm blocker
    test ! -e /usr/bin/blocker
    blockerctl --check-install
    {{ sudo }} pacman -R --noconfirm blocker-core
    test ! -e /usr/bin/blockerctl

# Build this distribution's packages and install them (asks for sudo; pacman, apt or dnf).
# `just install core` installs blocker-core alone: blockerctl and the helper, no Qt.
install part="all":
    #!/usr/bin/env bash
    set -euo pipefail
    case "{{ part }}" in
        all) names=(blocker-core blocker) ;;
        core) names=(blocker-core) ;;
        *) echo "just install [all|core]"; exit 2 ;;
    esac
    files=()
    if command -v pacman >/dev/null; then
        just arch
        for n in "${names[@]}"; do files+=(packaging/arch/$n-{{ version }}-*-any.pkg.tar.zst); done
        {{ sudo }} pacman -U --noconfirm "${files[@]}"
    elif command -v apt-get >/dev/null; then
        just deb
        for n in "${names[@]}"; do files+=(./target/debian/${n}_{{ version }}-*_all.deb); done
        {{ sudo }} apt-get install -y "${files[@]}"
    elif command -v dnf >/dev/null; then
        just rpm
        for n in "${names[@]}"; do files+=(target/rpm/RPMS/noarch/$n-{{ version }}-*.noarch.rpm); done
        {{ sudo }} dnf -y install "${files[@]}"
    else
        echo "No pacman, apt or dnf here: build packages with just arch, deb or rpm"
        exit 1
    fi
    blockerctl --version

# Remove the installed packages; your policies, sandboxes and history stay in your home folder
uninstall:
    #!/usr/bin/env bash
    set -euo pipefail
    if command -v pacman >/dev/null; then
        mapfile -t names < <(pacman -Qq blocker blocker-core 2>/dev/null || true)
        [ ${#names[@]} -eq 0 ] || {{ sudo }} pacman -R --noconfirm "${names[@]}"
    elif command -v apt-get >/dev/null; then {{ sudo }} apt-get remove -y blocker blocker-core
    elif command -v dnf >/dev/null; then
        mapfile -t names < <(rpm -q --qf '%{NAME}\n' blocker blocker-core 2>/dev/null | grep -v 'not installed' || true)
        [ ${#names[@]} -eq 0 ] || {{ sudo }} dnf -y remove "${names[@]}"
    else echo "No pacman, apt or dnf here"; exit 1; fi

# ---- releases ------------------------------------------------------------

# Set a new version everywhere it's recorded, e.g. just bump 0.2.0 "What changed"
bump new *note:
    packaging/bump-version.sh {{ new }} {{ quote(note) }}

# Fail unless TAG is v<the version in pyproject.toml> (CI's release job)
check-tag tag:
    @test "{{ tag }}" = "v{{ version }}" || { echo "tag {{ tag }}, but pyproject.toml says {{ version }}: run 'just bump'"; exit 1; }

# Your editor asks for the notes, or add --notes FILE. Needs tagalong 0.8, and gh, signed in once with: gh auth login
# A whole release of the commit you are at: waits for CI, tags it, waits for the packages, signs and publishes them
release tag *more: (check-tag tag)
    tagalong release {{ tag }} --install-notes {{ more }}

# Only its last step, for a tag that is pushed already
sign tag *more:
    tagalong sign https://github.com/shanefagan/blocker {{ tag }} --install-notes {{ more }}

# Remove build output
clean:
    rm -rf target dist build packaging/arch/pkg packaging/arch/src packaging/arch/*.pkg.tar.* packaging/arch/blocker-*.tar.gz
