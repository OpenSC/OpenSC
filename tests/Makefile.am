MAINTAINERCLEANFILES = $(srcdir)/Makefile.in

EXTRA_DIST = softhsm_2.6.1_ref.json softhsm_2.7.0_ref.json softhsm_fips_ref.json softhsm_libressl_ref.json freehsm_ref.json

TEST_EXTENSIONS = .sh
# This pushes the valgrind command to the test environment
AM_TESTS_ENVIRONMENT = \
	SOURCE_PATH='$(top_srcdir)'; \
	export SOURCE_PATH; \
	BUILD_PATH='$(top_builddir)'; \
	export BUILD_PATH;

@VALGRIND_CHECK_RULES@
if VALGRIND_ENABLED
VALGRIND_SUPPRESSIONS_FILES = $(srcdir)/opensc.supp
EXTRA_DIST += opensc.supp
VALGRIND_FLAGS = --num-callers=30 -q --keep-debuginfo=yes --gen-suppressions=all
# Do not run the bash scripts under valgrind
LOG_COMPILER = $(LOG_VALGRIND)
# the LD_PRELOAD is to avoid false positive leaks from pcsclite
AM_TESTS_ENVIRONMENT += \
	VALGRIND='$(LOG_VALGRIND)'; \
	LD_PRELOAD='$(PCSCLITE_PATH)'
endif

dist_noinst_SCRIPTS = common.sh \
                      init-softhsm.sh \
                      init-softokn.sh \
                      init-kryoptic.sh \
                      init-freehsm.sh \
                      test-manpage.sh \
                      test-duplicate-symbols.sh \
                      test-fuzzing.sh \
                      test-p11test.sh \
                      test-pkcs11-tool-test.sh \
                      test-pkcs11-tool-test-threads.sh \
                      test-pkcs11-tool-sign-verify.sh \
                      test-pkcs11-tool-allowed-mechanisms.sh \
                      test-pkcs11-tool-sym-crypt-test.sh \
                      test-pkcs11-tool-unwrap-wrap-test.sh \
                      test-pkcs11-tool-import.sh \
                      test-pkcs11-tool-uri-with-slot-id.sh \
                      test-pkcs11-tool-kem.sh \
                      test-pkcs11-tool-attributes.sh \
                      test-pkcs11-tool-uri-encoding.sh

.NOTPARALLEL:
TESTS = \
        test-manpage.sh \
        test-duplicate-symbols.sh \
        test-pkcs11-tool-test-threads.sh \
        test-pkcs11-tool-allowed-mechanisms.sh \
        test-pkcs11-tool-sym-crypt-test.sh \
        test-pkcs11-tool-kem.sh \
        test-pkcs11-tool-attributes.sh \
        test-pkcs11-tool-uri-encoding.sh
if ENABLE_OPENSSL
TESTS += \
        test-pkcs11-tool-test.sh \
        test-pkcs11-tool-sign-verify.sh \
        test-pkcs11-tool-unwrap-wrap-test.sh \
        test-pkcs11-tool-import.sh \
        test-pkcs11-tool-uri-with-slot-id.sh
if ENABLE_TESTS
if ENABLE_SHARED
if ENABLE_CMOCKA
TESTS += test-p11test.sh
endif
endif
endif
endif
# no tests expected to fail
#XFAIL_TESTS=
