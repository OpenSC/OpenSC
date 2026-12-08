!INCLUDE $(TOPDIR)\VERSION.mk

!IF "$(BUILD_NUMBER)" != ""
PACKAGE_VERSION_REVISION = $(BUILD_NUMBER)
!ENDIF

OPENSC_FEATURES = pcsc
PRODUCT_VERSION = $(PACKAGE_VERSION_MAJOR).$(PACKAGE_VERSION_MINOR).$(PACKAGE_VERSION_FIX).$(PACKAGE_VERSION_REVISION)
WIXFLAGS = \
	-d PRODUCT_NAME="$(VS_FF_PRODUCT_NAME)" \
	-d PRODUCT_BUGREPORT="$(PRODUCT_BUGREPORT)" \
	-d PRODUCT_URL="$(PRODUCT_URL)" \
	-d VS_FF_LEGAL_COMPANY_NAME="$(VS_FF_LEGAL_COMPANY_NAME)" \
	-d VS_FF_PRODUCT_UPDATES="$(VS_FF_PRODUCT_UPDATES)" \
	-d VS_FF_LEGAL_COMPANY_URL="$(VS_FF_LEGAL_COMPANY_URL)"
#Include support for minidriver
MINIDRIVER_DEF = /DENABLE_MINIDRIVER
WIXFLAGS = -d ENABLE_MINIDRIVER $(WIXFLAGS)

#Build MSI with the Windows Installer XML (WIX) toolkit
MSI_NAME = $(PRODUCT_NAME)-$(PACKAGE_VERSION_MAJOR).$(PACKAGE_VERSION_MINOR).$(PACKAGE_VERSION_FIX)$(PACKAGE_SUFFIX)_$(PLATFORM).msi
!IF "$(WIX_PACKAGES)" == ""
WIX_PACKAGES = $(TOPDIR)\win32\packages
WIX_VERSION = 7.0.0
!ENDIF
WIX_INCL_DIR = "/I$(WIX_PACKAGES)/wixtoolset.dutil/$(WIX_VERSION)/build/native/include" \
	"/I$(WIX_PACKAGES)/wixtoolset.wcautil/$(WIX_VERSION)/build/native/include"
WIX_LIBS = "$(WIX_PACKAGES)/wixtoolset.dutil/$(WIX_VERSION)/build/native/v14/$(PLATFORM)/dutil.lib" \
	"$(WIX_PACKAGES)/wixtoolset.wcautil/$(WIX_VERSION)/build/native/v14/$(PLATFORM)/wcautil.lib"

# Unit tests need cmocka (detected automatically from vcpkg), otherwise set
# TESTS_DEF, CMOCKA_CFLAGS (include directory preceded by "/I") and CMOCKA_LIB
#TESTS_DEF = /DENABLE_TESTS

#Include support for Secure Messaging
SM_DEF = /DENABLE_SM

#Build with debugging support
#DEBUG_DEF = /DDEBUG

!IF "$(BUILD_TYPE)" == ""
!IF "$(DEBUG_DEF)" == "/DDEBUG"
BUILD_TYPE = MTd
!ELSE
BUILD_TYPE = MT
!ENDIF
!ENDIF

# If vcpkg is configured, automatically detect and enable installed dependencies
!IF "$(VCPKG_INSTALLED)" != ""
!IF "$(VCPKG_DEFAULT_TRIPLET)" == ""
VCPKG_DEFAULT_TRIPLET = $(PLATFORM)-windows-static
!ENDIF
VCPKG_DIR = $(VCPKG_INSTALLED)\$(VCPKG_DEFAULT_TRIPLET)
!IF EXIST("$(VCPKG_DIR)\lib\libcrypto.lib")
OPENSSL_DEF = /DENABLE_OPENSSL
OPENSSL_DIR = $(VCPKG_DIR)
OPENSSL_LIB = $(VCPKG_DIR)\lib\libcrypto.lib
!ENDIF
!IF EXIST("$(VCPKG_DIR)\lib\zs.lib")
ZLIB_DEF = /DENABLE_ZLIB
ZLIB_INCL_DIR = /I$(VCPKG_DIR)\include
ZLIB_LIB = $(VCPKG_DIR)\lib\zs.lib
!ENDIF
!IF EXIST("$(VCPKG_DIR)\lib\eac.lib")
OPENPACE_DEF = /DENABLE_OPENPACE
OPENPACE_INCL_DIR = /I$(VCPKG_DIR)\include
OPENPACE_LIB = $(VCPKG_DIR)\lib\eac.lib
!ENDIF
!IF EXIST("$(VCPKG_DIR)\lib\cmocka.lib")
TESTS_DEF = /DENABLE_TESTS
CMOCKA_CFLAGS = /I$(VCPKG_DIR)\include /DCMOCKA_STATIC
CMOCKA_LIB = $(VCPKG_DIR)\lib\cmocka.lib
!ENDIF
!ENDIF

# If you want support for OpenSSL (needed for pkcs15-init tool, software hashing in PKCS#11 library and verification):
# - download and build OpenSSL
# - uncomment the line starting with OPENSSL_DEF
# - set the OPENSSL_INCL_DIR below to your openssl include directory, preceded by "/I"
# - set the OPENSSL_LIB below to your openssl lib file
#OPENSSL_DEF= /DENABLE_OPENSSL
!IF "$(OPENSSL_DEF)" == "/DENABLE_OPENSSL"
!IF "$(OPENSSL_DIR)" == ""
!IF "$(PLATFORM)" == "x86"
OPENSSL_DIR = C:\OpenSSL-Win32
!ELSE
OPENSSL_DIR = C:\OpenSSL-Win64
!ENDIF
!ENDIF
OPENSSL_INCL_DIR = /I$(OPENSSL_DIR)\include

!IF "$(OPENSSL_LIB)" == ""
OPENSSL_LIB = $(OPENSSL_DIR)\lib\VC\$(PLATFORM)\$(BUILD_TYPE)\libcrypto_static.lib
!ENDIF
OPENSSL_LIB = $(OPENSSL_LIB) user32.lib advapi32.lib crypt32.lib ws2_32.lib
# Size of OpenSSL secure heap in bytes (must be a power of 2).
# Minimum allocation chunk size (32 bytes) is configured in sc_context_create().
# OPENSSL_EXTRA_CFLAGS = /DOPENSSL_SECURE_MALLOC_SIZE=65536

PROGRAMS_OPENSSL = cryptoflex-tool.exe pkcs15-init.exe netkey-tool.exe piv-tool.exe \
	westcos-tool.exe sc-hsm-tool.exe dnie-tool.exe gids-tool.exe lteid-tool.exe
OPENSC_FEATURES = $(OPENSC_FEATURES) openssl
WIXFLAGS = -d OpenSSL $(WIXFLAGS)
!ENDIF


# If you want support for zlib (Used for PIV and actalis):
# - uncomment the line starting with ZLIB_DEF
# - download zlib-dll to C:\zlib-dll (zlib1.dll is added to the installer)
# - or set ZLIB_INCL_DIR (include directory preceded by "/I") and ZLIB_LIB for a static zlib
#ZLIB_DEF = /DENABLE_ZLIB
!IF "$(ZLIB_DEF)" == "/DENABLE_ZLIB"
!IF "$(ZLIB_LIB)" == ""
ZLIB_INCL_DIR = /IC:\zlib-dll\include
ZLIB_LIB = C:\zlib-dll\lib\zdll.lib
WIXFLAGS = -d zlib="C:\zlib-dll" $(WIXFLAGS)
!ENDIF
OPENSC_FEATURES = $(OPENSC_FEATURES) zlib
!ENDIF


# If you want support for EAC:
# - Download OpenPACE and
# - uncomment the line starting with OPENPACE_DEF
# - set the OPENPACE_INCL_DIR below to the OpenPACE include directory preceded by "/I"
# - set the OPENPACE_LIB below to your OpenPACE lib file
#OPENPACE_DEF= /DENABLE_OPENPACE
!IF "$(OPENPACE_DEF)" == "/DENABLE_OPENPACE"
!IF "$(OPENPACE_DIR)" == ""
OPENPACE_DIR = C:\openpace
!ENDIF
!IF "$(OPENPACE_INCL_DIR)" == ""
OPENPACE_INCL_DIR = /I$(OPENPACE_DIR)\src
!ENDIF
!IF "$(OPENPACE_LIB)" == ""
OPENPACE_LIB = $(OPENPACE_DIR)\src\libeac.lib
!ENDIF
!IF "$(OPENSSL_DEF)" == "/DENABLE_OPENSSL"
# Build only when OpenPACE and OpenSSL are available
PROGRAMS_OPENPACE = npa-tool.exe cedulauy-tool.exe
!ENDIF
WIXFLAGS = -d OpenPACE $(WIXFLAGS)
!ENDIF


# Used for MiniDriver
!IF "$(WINDOWSSDKDIR)" == ""
WINDOWSSDKDIR = C:\Program Files (x86)\Windows Kits\10
!ENDIF
CPDK_INCL_DIR = "/I$(WINDOWSSDKDIR)\Cryptographic Provider Development Kit\Include"

DEFS = /DWINVER=0x0601 /D_WIN32_WINNT=0x0601 /DWIN32_LEAN_AND_MEAN /DOPENSC_FEATURES="\"$(OPENSC_FEATURES)\"" \
	/DPACKAGE_NAME="\"$(PRODUCT_NAME)\"" /DPACKAGE_VERSION="\"$(PRODUCT_VERSION)\"" \
	/DOPENSC_VERSION_MAJOR=$(PACKAGE_VERSION_MAJOR) /DOPENSC_VERSION_MINOR=$(PACKAGE_VERSION_MINOR) \
	/DOPENSC_VERSION_FIX=$(PACKAGE_VERSION_FIX) /DOPENSC_VERSION_REVISION=$(PACKAGE_VERSION_REVISION) \
	/DOPENSC_SCM_REVISION="\"$(PACKAGE_SCM_REVISION)\"" \
	/DOPENSC_VS_FF_COMPANY_NAME="\"$(VS_FF_LEGAL_COMPANY_NAME)\"" /DOPENSC_VS_FF_PRODUCT_NAME="\"$(VS_FF_PRODUCT_NAME)\"" \
	/DOPENSC_VS_FF_LEGAL_COPYRIGHT="\"$(VS_FF_LEGAL_COPYRIGHT)\"" /DOPENSC_VS_FF_COMMENTS="\"$(VS_FF_COMMENTS)\""
COPTS = /nologo /utf-8 /Zi /GS /W3 /WX /D_CRT_SECURE_NO_DEPRECATE /D_CRT_NONSTDC_NO_WARNINGS /DHAVE_CONFIG_H \
	$(DEFS) $(DEBUG_DEF) $(OPENPACE_DEF) $(OPENSSL_DEF) $(ZLIB_DEF) $(MINIDRIVER_DEF) $(SM_DEF) $(TESTS_DEF) $(OPENSSL_EXTRA_CFLAGS) \
	/I$(TOPDIR)\win32 /I$(TOPDIR)\src $(OPENPACE_INCL_DIR) $(OPENSSL_INCL_DIR) $(ZLIB_INCL_DIR) $(CPDK_INCL_DIR)
LINKFLAGS = /nologo /INCREMENTAL:NO /NXCOMPAT /DYNAMICBASE /DEBUG /NODEFAULTLIB:MSVCRT /NODEFAULTLIB:MSVCRTD /MANIFEST:embed
LIBFLAGS = /nologo

!IF "$(DEBUG_DEF)" == "/DDEBUG"
LINKFLAGS = $(LINKFLAGS) /NODEFAULTLIB:LIBCMT
COPTS = /Od /$(BUILD_TYPE) $(COPTS)
!ELSE
LINKFLAGS = $(LINKFLAGS) /NODEFAULTLIB:LIBCMTD /OPT:REF /OPT:ICF
# Release build: optimize and disable asserts
COPTS = /O1 /$(BUILD_TYPE) /DNDEBUG $(COPTS)
!ENDIF

.SUFFIXES: .exports .def

.c.obj::
	cl $(COPTS) /c $<

.cpp.obj::
	cl $(COPTS) $(WIX_INCL_DIR) /c $<

.rc.res::
	rc $(DEFS) /l 0x0409 /I$(TOPDIR)\win32 $<

.exports.def:
	echo LIBRARY > $*.def
	echo EXPORTS >> $*.def
	type $*.exports >> $*.def

clean::
	del /Q *.obj *.dll *.exe *.pdb *.lib *.def *.res
