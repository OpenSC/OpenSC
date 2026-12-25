MAINTAINERCLEANFILES = $(srcdir)/Makefile.in
EXTRA_DIST = Makefile.mak
CLEANFILES = scconf-test.conf pkcs11-hotplug-test.conf

if ENABLE_CMOCKA
include $(top_srcdir)/aminclude_static.am
clean-local: code-coverage-clean
distclean-local: code-coverage-dist-clean

@VALGRIND_CHECK_RULES@
if VALGRIND_ENABLED
#VALGRIND_SUPPRESSIONS_FILES = $(top_srcdir)/tests/opensc.supp
VALGRIND_FLAGS = --num-callers=30 -q --keep-debuginfo=yes --gen-suppressions=all
# to avoid false positive leaks from pcsclite
TESTS_ENVIRONMENT = LD_PRELOAD='$(PCSCLITE_PATH)'
endif

noinst_PROGRAMS = asn1 simpletlv cachedir pkcs15filter openpgp-tool hextobin \
	decode_ecdsa_signature check_macro_reference_loop strip_pkcs1_2_padding \
	base64 parse_pkcs11_uri scconf pkcs11-params pkcs15-tlv-record
TESTS = asn1 simpletlv cachedir pkcs15filter openpgp-tool hextobin \
	decode_ecdsa_signature check_macro_reference_loop strip_pkcs1_2_padding \
	base64 parse_pkcs11_uri scconf pkcs11-params pkcs15-tlv-record

noinst_HEADERS = torture.h fake-pcsc.h

AM_CFLAGS = -I$(top_srcdir)/src/ \
	$(CODE_COVERAGE_CFLAGS) \
	$(OPTIONAL_OPENSSL_CFLAGS) \
	$(CMOCKA_CFLAGS)
AM_CPPFLAGS =$(CODE_COVERAGE_CPPFLAGS)
LDADD = $(top_builddir)/src/libopensc/libopensc.la \
	$(top_builddir)/src/common/libscdl.la \
	$(top_builddir)/src/common/libcompat.la \
	$(CODE_COVERAGE_LIBS) \
	$(OPTIONAL_OPENSSL_LIBS) \
	$(CMOCKA_LIBS)

asn1_SOURCES = asn1.c
simpletlv_SOURCES = simpletlv.c
cachedir_SOURCES = cachedir.c
pkcs15filter_SOURCES = pkcs15-emulator-filter.c
openpgp_tool_SOURCES = openpgp-tool.c $(top_builddir)/src/tools/openpgp-tool-helpers.c
hextobin_SOURCES = hextobin.c
decode_ecdsa_signature_SOURCES = decode_ecdsa_signature.c
check_macro_reference_loop_SOURCES = check_macro_reference_loop.c
strip_pkcs1_2_padding_SOURCES = strip_pkcs1_2_padding.c
base64_SOURCES = base64.c
parse_pkcs11_uri_SOURCES = parse_pkcs11_uri.c
pkcs15_tlv_record_SOURCES = pkcs15-tlv-record.c
scconf_SOURCES = scconf.c
pkcs11_params_SOURCES = pkcs11-params.c

if ENABLE_STATIC
noinst_PROGRAMS += idprime
TESTS += idprime
idprime_SOURCES = idprime.c
idprime_LDFLAGS = -static
endif

if ENABLE_SHARED
if ENABLE_PCSC
if !WIN32
noinst_PROGRAMS += pkcs11-hotplug
TESTS += pkcs11-hotplug

# The -rpath is needed to build a shared library that is not installed
noinst_LTLIBRARIES = fake-pcsc.la
fake_pcsc_la_SOURCES = fake-pcsc.c
fake_pcsc_la_CFLAGS = $(AM_CFLAGS) $(OPTIONAL_PCSC_CFLAGS)
fake_pcsc_la_LIBADD =
fake_pcsc_la_LDFLAGS = -module -shared -avoid-version -rpath /nowhere

pkcs11_hotplug_SOURCES = pkcs11-hotplug.c
pkcs11_hotplug_CPPFLAGS = $(AM_CPPFLAGS) \
	-DFAKE_PCSC_PATH=\"$(abs_builddir)/.libs/fake-pcsc.so\" \
	-DPKCS11_MODULE_PATH=\"$(abs_top_builddir)/src/pkcs11/.libs/opensc-pkcs11.so\"
pkcs11_hotplug_DEPENDENCIES = fake-pcsc.la $(top_builddir)/src/pkcs11/opensc-pkcs11.la
endif
endif
endif

if ENABLE_ZLIB
noinst_PROGRAMS += compression
TESTS += compression

compression_SOURCES = compression.c
compression_LDADD = $(LDADD) $(OPTIONAL_ZLIB_LIBS)
endif

if ENABLE_OPENSSL
noinst_PROGRAMS += sm pkcs11-verify
TESTS += sm pkcs11-verify

sm_SOURCES = sm.c
sm_LDADD = $(top_builddir)/src/sm/libsm.la $(LDADD)
pkcs11_verify_SOURCES = pkcs11-verify.c
endif

if ENABLE_STATIC
if ENABLE_SM
if ENABLE_OPENPACE
if ENABLE_ZLIB
noinst_PROGRAMS += chipdocit
TESTS += chipdocit

chipdocit_SOURCES = chipdocit.c
chipdocit_LDADD = $(LDADD) $(OPENPACE_LIBS) $(OPTIONAL_ZLIB_LIBS)
# Static link: the card driver and emulator entry points are internal symbols.
chipdocit_LDFLAGS = -static
endif
endif
endif
endif

endif
