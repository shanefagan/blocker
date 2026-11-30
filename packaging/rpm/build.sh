#!/bin/sh
# SPDX-License-Identifier: MIT
#
# Pack the source tarball and run rpmbuild.
#
#   packaging/rpm/build.sh          # .src.rpm and .rpm, in target/rpm/
#   packaging/rpm/build.sh --srpm   # .src.rpm only, for COPR or mock
set -eu

mode=-ba
case "${1:-}" in
    --srpm) mode=-bs ;;
    "") ;;
    *) echo "usage: $0 [--srpm]" >&2; exit 2 ;;
esac

cd "$(dirname "$0")/../.."
name=blocker
ver=$(sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml | head -n1)
spec=packaging/rpm/$name.spec
if ! grep -Eq "^Version:[[:space:]]+$ver\$" "$spec"; then
    echo "$spec: Version does not match pyproject.toml ($ver)" >&2
    exit 1
fi

top=$PWD/target/rpm
rm -rf "$top"
mkdir -p "$top/SOURCES"

if git rev-parse --verify HEAD >/dev/null 2>&1; then
    tree=$(git stash create)
    git archive --format=tar.gz --prefix="$name-$ver/" \
        -o "$top/SOURCES/$name-$ver.tar.gz" "${tree:-HEAD}"
else
    tar -czf "$top/SOURCES/$name-$ver.tar.gz" \
        --exclude='./target' --exclude='./.venv' --exclude='./.git' \
        --exclude='__pycache__' --exclude='*.pyc' \
        --transform "s,^\./,$name-$ver/," .
fi

rpmbuild "$mode" \
    --define "_topdir $top" \
    --define "_sourcedir $top/SOURCES" \
    "$spec"

find "$top/SRPMS" "$top/RPMS" -name '*.rpm' 2>/dev/null
