#!/bin/bash

set -ex -o xtrace

export PKG_CONFIG_PATH=/usr/local/lib/pkgconfig;

if [ -x "/bin/sudo" ]; then
	SUDO="sudo"
fi

SUFFIX="-${GITHUB_SHA:0:7}"
if [ "$GITHUB_REF_TYPE" == "tag" ]; then
	if [[ "$GITHUB_REF_NAME" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
		# Tag matches the version scheme without suffix -- no suffix needed
		SUFFIX=""
	elif [[ "$GITHUB_REF_NAME" =~ ^[0-9]+\.[0-9]+\.[0-9]+(.+)$ ]]; then
		# rc suffix after version. Use the suffix part only
		SUFFIX="${BASH_REMATCH[1]}"
	fi
fi
if [ -n "$SUFFIX" ]; then
	./bootstrap.ci -s "$SUFFIX"
else
	./bootstrap
fi

if [ "$RUNNER_OS" == "macOS" ]; then
	if [ "$1" == "libressl" ]; then
		export OPENSSL_LIBS="-L/opt/homebrew/opt/libressl/lib -lcrypto"
		export OPENSSL_CFLAGS="-I/opt/homebrew/opt/libressl/include"
	else
		./MacOSX/build
		exit $?
	fi
fi

if [ "$1" == "mingw" -o "$1" == "mingw32" ]; then
	mkdir -p src/minidriver/CNG
	wget https://raw.githubusercontent.com/open-eid/minidriver/master/cardmod.h -O src/minidriver/CNG/cardmod.h
	if [ "$1" == "mingw" ]; then
		HOST=x86_64-w64-mingw32
	elif [ "$1" == "mingw32" ]; then
		HOST=i686-w64-mingw32
	fi
	unset CC
	unset CXX
	CFLAGS="-I$PWD/src/minidriver/CNG -Wno-error=unknown-pragmas" \
	CPPFLAGS="-DNTDDI_VERSION=0x06010000" \
	./configure --host=$HOST --with-completiondir=/tmp --disable-openssl --disable-readline --disable-zlib --enable-minidriver --enable-notify --prefix=$PWD/win32/opensc || cat config.log;
	make -j 4 V=1
	# no point in running tests on mingw
else
	if [ "$1" == "ix86" ]; then
		export SET_CFLAGS="-m32"
		export LDFLAGS="-m32"
	fi
	if [ "$1" == "fips" ]; then
		export OPENSSL_FORCE_FIPS_MODE=1
	fi
	# normal procedure

	CONFIGURE_FLAGS="--disable-dependency-tracking"
	if [ "$RUNNER_OS" != "macOS" ]; then
		CONFIGURE_FLAGS="$CONFIGURE_FLAGS --enable-doc"
	fi
	if [ "$1" != "clang-tidy" ]; then
		CONFIGURE_FLAGS="$CONFIGURE_FLAGS CLANGTIDY=/bin/no-clang-tidy"
	fi
	if [ "$1" == "piv-sm" ]; then
		CONFIGURE_FLAGS="$CONFIGURE_FLAGS --enable-piv-sm"
	fi
	if [ "$1" == "valgrind" -o "$2" == "valgrind" ]; then
		CONFIGURE_FLAGS="$CONFIGURE_FLAGS --disable-notify --enable-valgrind --disable-integration-tests"
	fi
	if [ "$1" == "no-shared" ]; then
		CONFIGURE_FLAGS="$CONFIGURE_FLAGS --disable-shared"
	fi
	if [ "$1" == "no-openssl" ]; then
		CONFIGURE_FLAGS="$CONFIGURE_FLAGS --disable-openssl"
	fi
	if [ "$1" == "no-readers" ]; then
		CONFIGURE_FLAGS="$CONFIGURE_FLAGS --disable-pcsc --disable-cryptotokenkit --disable-openct --disable-ctapi"
	fi
	./configure $CONFIGURE_FLAGS
	make -j 4 V=1 CFLAGS="-DDEBUG_PROFILE=1 $SET_CFLAGS"
	# 32b build has some issues to find openssl correctly
	if [ "$1" == "valgrind" ]; then
		set +e
		make check-valgrind-memcheck
		RV=$?
		if [ $RV -ne 0 ]; then
			./.github/dump-logs.sh
			exit $RV
		fi
		set -e
	elif [ "$1" != "ix86" ]; then
		set +e
		make check
		RV=$?
		if [ $RV -ne 0 ]; then
			./.github/dump-logs.sh
			exit $RV
		fi
		set -e
	fi

	if [ -n "$GITHUB_ACTIONS" ] && command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
		untracked=$(git ls-files --others --exclude-standard)
		if [ -n "$untracked" ]; then
			echo "Error: Build/tests left untracked files not covered by .gitignore:"
			echo "$untracked"
			exit 1
		fi
	fi
fi

# this is broken in old ubuntu
if [ "$1" == "dist" -o "$2" == "dist" ]; then
	set +e
	DISTCHECK_CONFIGURE_FLAGS="$CONFIGURE_FLAGS"
	make distcheck
	RV=$?
	if [ $RV -ne 0 ]; then
		./.github/dump-logs.sh $SUFFIX
		exit $RV
	fi
	set -e
	make dist
fi

if [ "$RUNNER_OS" != "macOS" ]; then
	$SUDO make install
fi
if [ "$1" == "mingw" -o "$1" == "mingw32" ]; then
	# pack installed files
	wine "C:/Program Files/Inno Setup 5/ISCC.exe" win32/OpenSC.iss
fi
