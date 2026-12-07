#!/bin/sh
# Static checks and unit tests (runs on the Ubuntu runner, no FreeBSD needed).
set -eu
cd "$(dirname "$0")/.."
P=sysutils/notifications
S=$P/src/opnsense/scripts/notifications
echo ">>> PHP syntax"
find $P -name '*.php' -o -name '*.inc' | while read -r f; do php -l "$f" > /dev/null; done
echo ">>> Python syntax"
python3 -m py_compile $S/*.py tests/*.py
echo ">>> XML well-formed"
find $P -name '*.xml' -exec python3 -c 'import sys,xml.etree.ElementTree as E;[E.parse(f) for f in sys.argv[1:]]' {} +
echo ">>> shell syntax"
for f in ci/*.sh tools/*.sh install.sh $P/src/etc/rc.d/notifications; do sh -n "$f"; done
echo ">>> scripts get their executable bit at build and install time"
for f in notifyd.py notifyctl.py rc.d/notifications; do
    grep -q "chmod 0755.*$(basename "$f")" ci/build-freebsd.sh
    grep -q "chmod 0755.*$(basename "$f")" tools/install-manual.sh
done
echo ">>> tag matches plugin version"
VER=$(awk '/^PLUGIN_VERSION=/{print $2}' $P/Makefile)
REV=$(awk '/^PLUGIN_REVISION=/{print $2}' $P/Makefile)
[ -n "$REV" ] && [ "$REV" != "0" ] && VER="${VER}_${REV}"
case "${GITHUB_REF:-}" in
    refs/tags/v*) [ "${GITHUB_REF#refs/tags/v}" = "$VER" ] || { echo "tag ${GITHUB_REF#refs/tags/} != plugin version $VER"; exit 1; } ;;
esac
echo ">>> VERSION file matches Makefile (used by the in-app update check)"
BASEVER=$(awk '/^PLUGIN_VERSION=/{print $2}' $P/Makefile)
[ "$(tr -d '[:space:]' < $S/VERSION)" = "$BASEVER" ] || { echo "VERSION file != Makefile PLUGIN_VERSION $BASEVER"; exit 1; }
echo ">>> unit tests"
python3 tests/test_backend.py
find . -name __pycache__ -prune -exec rm -rf {} +
echo "all checks passed (plugin version $VER)"
