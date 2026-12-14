#!/bin/bash

set -ex -o xtrace

FREEHSM_VERSION="${FREEHSM_VERSION:-v2.10.0}"

# Generic dependencies
DEPS="make /usr/bin/xsltproc docbook-style-xsl autoconf automake libtool bash-completion vim-common softhsm openssl diffutils openpace openpace-devel gawk nss-softokn nss-tools"

CLANG=0
IX86=0
KRYOPTIC=0
FREEHSM=0

for arg in "$@"; do
	case "$arg" in
	clang)
		CLANG=1
		;;
	ix86)
		IX86=1
		;;
	kryoptic)
		KRYOPTIC=1
		;;
	freehsm)
		FREEHSM=1
		;;
	esac
done

if [ "$CLANG" == "1" ]; then
	DEPS="$DEPS clang"
else
	DEPS="$DEPS gcc gcc-c++"
fi

# 64bit or 32bit dependencies
if [ "$IX86" == "1" ]; then
	DEPS="$DEPS pcsc-lite-devel*.i686 readline-devel*.i686 openssl-devel*.i686 zlib-ng-devel*.i686 libcmocka-devel*.i686 glibc-devel*i686 libgcc.i686 libatomic.i686"
else
	DEPS="$DEPS pcsc-lite-devel readline-devel openssl-devel zlib-ng-devel libcmocka-devel"
fi

if [ "$KRYOPTIC" == "1" ]; then
	DEPS="$DEPS kryoptic"
fi

if [ "$FREEHSM" == "1" ]; then
	DEPS="$DEPS git python3"
fi

sudo dnf install -y $DEPS

if [ "$FREEHSM" == "1" ]; then
	rm -rf /tmp/freehsm
	git clone --depth 1 --branch "$FREEHSM_VERSION" \
		https://github.com/afchine1337/freehsm /tmp/freehsm
	make -C /tmp/freehsm PROFILE=all-mechanisms
	sudo install -m 755 /tmp/freehsm/libfreehsm.so /usr/local/lib/
fi

XFAIL_TESTS="test-pkcs11-tool-test-threads.sh test-pkcs11-tool-test.sh"

# In FIPS mode, OpenSSL doesn't allow RSA-PKCS, this is hardcoded into OpenSSL
# and we cannot influence it. Hence, the test is expected to fail in FIPS mode.
if [[ -f "/proc/sys/crypto/fips_enabled" && $(cat /proc/sys/crypto/fips_enabled) == "1" ]]; then
	XFAIL_TESTS+=" test-pkcs11-tool-unwrap-wrap-test.sh"
fi

sed -i -e "/XFAIL_TESTS/,$ {
  s/XFAIL_TESTS.*/XFAIL_TESTS=$XFAIL_TESTS/
  q
}" tests/Makefile.am
