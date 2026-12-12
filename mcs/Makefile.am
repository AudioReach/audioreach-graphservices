# libmcs: ATS Media Control Service (MCS) back end.
# libar-ats dlopen()s libmcs.so by name when built with --with-mcs.

pkgconfigdir = $(libdir)/pkgconfig
pkgconfig_DATA = mcs.pc
EXTRA_DIST = $(pkgconfig_DATA)

AM_CFLAGS = -I$(srcdir)/inc \
            -I$(top_srcdir)/ar_osal/api \
            -I$(top_srcdir)/acdb/ats/mcs/common/api \
            -I$(top_srcdir)/gpr/datalinks/gpr_lx/inc \
            $(MCS_DEPS_CFLAGS) \
            @GLIB_CFLAGS@ -include glib.h \
            -DLINUX_ENABLED \
            -DMCS_DEFAULT_CONFIG_PATH=\"$(MCS_CONFIG_PATH)\"

if USE_G_STR_FUNC
AM_CFLAGS += -Dstrlcpy=g_strlcpy -Dstrlcat=g_strlcat
endif

library_includedir = $(includedir)/mcs
library_include_HEADERS = ./inc/mcs.h

lib_LTLIBRARIES = libmcs.la
libmcs_la_SOURCES = ./src/mcs.c
libmcs_la_CFLAGS = $(AM_CFLAGS) -fvisibility=hidden
libmcs_la_LIBADD = -L$(top_builddir)/ar_osal -lar-osal \
                   $(MCS_DEPS_LIBS) @GLIB_LIBS@
# libmcs is opened by name, so no SONAME version. libar-ats also defines
# mcs_init/mcs_stream_cmd: bind every internal reference locally.
libmcs_la_LDFLAGS = -shared -avoid-version -Wl,-Bsymbolic -Wl,--no-undefined

# mcs_test: exercise libmcs on the target without ARC/QACT
bin_PROGRAMS = mcs_test
mcs_test_SOURCES = ./test/src/mcs-test.c
mcs_test_CFLAGS = -I$(top_srcdir)/acdb/ats/mcs/common/api -I$(top_srcdir)/ar_osal/api $(MCS_DEPS_CFLAGS)
mcs_test_LDADD = libmcs.la
