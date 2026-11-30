#!/bin/sh
# SPDX-License-Identifier: MIT
#
# Build the .deb in target/debian/ with dpkg-buildpackage.
set -eu

cd "$(dirname "$0")/../.."
name=blocker
ver=$(sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml | head -n1)
deb=$(sed -n '1s/^blocker (\([^-]*\)-.*/\1/p' packaging/debian/changelog)
if [ "$deb" != "$ver" ]; then
    echo "packaging/debian/changelog is at $deb, pyproject.toml at $ver: run 'just bump'" >&2
    exit 1
fi

top=$PWD/target/debian
rm -rf "$top"
mkdir -p "$top"
src=$top/$name-$ver

if git rev-parse --verify HEAD >/dev/null 2>&1; then
    tree=$(git stash create)
    git archive --format=tar --prefix="$name-$ver/" "${tree:-HEAD}" | tar -x -C "$top"
else
    mkdir -p "$src"
    tar -cf - --exclude='./target' --exclude='./.venv' --exclude='./.git' \
        --exclude='__pycache__' --exclude='*.pyc' . | tar -xf - -C "$src"
fi

mv "$src/packaging/debian" "$src/debian"
rm "$src/debian/build.sh"
chmod +x "$src/debian/rules"
(cd "$src" && dpkg-buildpackage -b -us -uc)
rm -rf "$src"

find "$top" -name '*.deb'
