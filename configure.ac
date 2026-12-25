#                                               -*- Autoconf -*-
# configure.ac -- Autoconf script for args
#

# Process this file with autoconf to produce a configure script

# Requires autoconf tool later than 2.61
AC_PREREQ(2.69)

AC_INIT([args],1.1.3)
# Does not strictly follow GNU Coding standards
AM_INIT_AUTOMAKE([-Wall -Werror foreign subdir-objects])
LT_INIT
AC_PROG_CC
AC_PROG_CXX
AC_PROG_LIBTOOL
AM_PROG_AR

# Default libtool version for libraries without ABI changes
m4_define([LT_MAJOR], [1])
m4_define([LT_MINOR], [1])
m4_define([LT_PATCH], [3])

AC_SUBST([LT_VERSION], LT_MAJOR.LT_MINOR.LT_PATCH)
AC_SUBST([LT_VERSION_NUMBER], LT_MAJOR:LT_MINOR:LT_PATCH)

# GSL-specific libtool version
m4_define([GSL_LT_MAJOR], [1])
m4_define([GSL_LT_MINOR], [1])
m4_define([GSL_LT_PATCH], [3])

AC_SUBST([GSL_LT_VERSION], GSL_LT_MAJOR.GSL_LT_MINOR.GSL_LT_PATCH)
AC_SUBST([GSL_LT_VERSION_NUMBER], GSL_LT_MAJOR:GSL_LT_MINOR:GSL_LT_PATCH)

AC_ARG_WITH([qcom],
    AS_HELP_STRING([install qcom header files (default is no)]),
    [with_qcom=$withval],
    [with_qcom=no])
AM_CONDITIONAL([ARGS_VENDOR_QCOM], [test "x${with_qcom}" = "xyes"])

AC_ARG_WITH([syslog],
    AS_HELP_STRING([use syslog (default is no)]),
    [with_syslog=$withval],
    [with_syslog=no])
AM_CONDITIONAL([ARGS_USE_SYSLOG], [test "x${with_syslog}" = "xyes"])

AC_ARG_WITH([kernelheader],
    AS_HELP_STRING([use kernelheader (default is no)]),
    [with_kernelheader=$withval],
    [with_kernelheader=no])
AM_CONDITIONAL([KERNEL_HEADER], [test "x${with_kernelheader}" = "xyes"])

AC_ARG_WITH(sanitized-headers,
    AS_HELP_STRING([--with-sanitized-headers=DIR],
    [Specify the location of the sanitized Linux headers]),
    [CFLAGS="$CFLAGS -I$withval"])

AC_ARG_WITH([glib],
    AC_HELP_STRING([--with-glib],
    [enable glib, Build against glib. Use this when building for HLOS systems which use glib]))

if (test "x${with_glib}" = "xyes"); then
        PKG_CHECK_MODULES(GTHREAD, gthread-2.0 >= 2.16, dummy=yes,
                                AC_MSG_ERROR(GThread >= 2.16 is required))
        PKG_CHECK_MODULES(GLIB, glib-2.0 >= 2.16, dummy=yes,
                                AC_MSG_ERROR(GLib >= 2.16 is required))
        GLIB_CFLAGS="$GLIB_CFLAGS $GTHREAD_CFLAGS"
        GLIB_LIBS="$GLIB_LIBS $GTHREAD_LIBS"

        AC_SUBST(GLIB_CFLAGS)
        AC_SUBST(GLIB_LIBS)
fi

AM_CONDITIONAL(USE_GLIB, test "x${with_glib}" = "xyes")

AC_CHECK_FUNCS([strlcpy])
AM_CONDITIONAL(USE_G_STR_FUNC,
    [test "x${with_glib}" = "xyes" && ! test "x$ac_cv_func_strlcpy" = "xyes"])

AC_ARG_WITH([cutils],
    AS_HELP_STRING([Use cutils (default is yes)]),
    [with_cutils=$withval],
    [with_cutils=yes])
AM_CONDITIONAL([CUTILS_SUPPORTED], [test "x${with_cutils}" = "xyes"])

AC_ARG_ENABLE([debuggable],
    AS_HELP_STRING([--enable-debuggable],
        [Treat this build as debuggable on non-Android platforms, enabling ATS file transfer and ACDB reinit (default is no)]),
    [enable_debuggable=$enableval],
    [enable_debuggable=no])
AM_CONDITIONAL([DEBUGGABLE_BUILD], [test "x${enable_debuggable}" = "xyes"])

AC_ARG_WITH([ats_transport_tcp_ip],
    AS_HELP_STRING([Use ats transport TCP/IP (default is yes)]),
    [with_ats_transport_tcp_ip=$withval],
    [with_ats_transport_tcp_ip=yes])
AM_CONDITIONAL([USES_ATS_TRANSPORT_TCPIP], [test "x${with_ats_transport_tcp_ip}" = "xyes"])

AC_ARG_WITH([dummy_diag],
      AC_HELP_STRING([--with-dummy_diag],
         [use dummy diag instead of libdiag (default is yes)]),
         [with_dummy_diag=$withval],
         [with_dummy_diag=yes])

if (test "x${with_dummy_diag}" = "xno"); then
        PKG_CHECK_MODULES([DIAG], [diag])
        AC_SUBST([DIAG_CFLAGS])
        AC_SUBST([DIAG_LIBS])
fi

AM_CONDITIONAL(USE_DUMMY_DIAG, test "x${with_dummy_diag}" = "xyes")

AC_ARG_WITH([audio_dma_support],
    AS_HELP_STRING([use audio_dma_support (default is no)]),
    [with_audio_dma_support=$withval],
    [with_audio_dma_support=no])
AM_CONDITIONAL([AUDIO_DMA_SUPPORT], [test "x${with_audio_dma_support}" = "xyes"])

AC_ARG_WITH([mdsp-proc],
    AS_HELP_STRING([--with-mdsp-proc],[Enable MDSP processor support (default is no)]),
    [with_mdsp_proc=$withval],
    [with_mdsp_proc=no])
AM_CONDITIONAL([MDSP_PROC], [test "x${with_mdsp_proc}" = "xyes"])

AC_ARG_WITH([libdiag_headers],
    AS_HELP_STRING([--with-libdiag_headers],[use libdiag headers only (default is no)]),
    [with_libdiag_headers=$withval],
    [with_libdiag_headers=no])
AM_CONDITIONAL([LIBDIAG_HEADERS], [test "x${with_libdiag_headers}" = "xyes"])

AC_ARG_WITH([libion],
    AS_HELP_STRING([use libion (default is no)]),
    [with_libion=$withval],
    [with_libion=no])

if (test "x${with_libion}" = "xyes"); then
    PKG_CHECK_MODULES([LIBION], [libion])
    AC_SUBST([LIBION_CFLAGS])
fi

AM_CONDITIONAL([LIBION_SUPPORTED], [test "x${with_libion}" = "xyes"])

AC_ARG_WITH([are_on_apps],
    AS_HELP_STRING([--with-are-on-apps],[Enable ARE (SPF) on APPS support (default is no)]),
    [with_are_on_apps=$withval],
    [with_are_on_apps=no])
AM_CONDITIONAL([USE_ARE_ON_APPS], [test "x${with_are_on_apps}" = "xyes"])

AC_ARG_WITH([msm_audio_ion_disable],
    AS_HELP_STRING([MSM audio ion disable (default is no)]),
    [with_msm_audio_ion_disable=$withval],
    [with_msm_audio_ion_disable=no])
AM_CONDITIONAL([ION_DRIVER_NOT_SUPPORTED], [test "x${with_msm_audio_ion_disable}" = "xyes"])

AC_ARG_WITH([audio-dynamic-pd],
    AS_HELP_STRING([--with-audio-dynamic-pd],
        [Enable audio dynamic PD support (default is auto)]),
    [with_audio_dynamic_pd=$withval],
    [with_audio_dynamic_pd=auto])
AS_CASE([${with_audio_dynamic_pd}],
    [enable], [with_audio_dynamic_pd=yes],
    [disable], [with_audio_dynamic_pd=no])
AS_IF([test "x${with_audio_dynamic_pd}" != "xno"], [
    PKG_CHECK_MODULES([FASTRPC], [adsprpc],
        [with_audio_dynamic_pd=yes],
        [AS_IF([test "x${with_audio_dynamic_pd}" = "xyes"],
            [AC_MSG_ERROR([audio dynamic PD requires fastrpc (adsprpc)])],
            [with_audio_dynamic_pd=no])])])
AM_CONDITIONAL([AUDIO_DYNAMIC_PD_ENABLED],
    [test "x${with_audio_dynamic_pd}" = "xyes"])

AC_ARG_WITH([pd-notifier],
    AS_HELP_STRING([Enable PD notifier support (default is no)]),
    [with_pd_notifier=$withval],
    [with_pd_notifier=no])
AM_CONDITIONAL([USE_PD_NOTIFIER], [test "x${with_pd_notifier}" = "xyes"])

if test "x${with_pd_notifier}" = "xyes"; then
    PKG_CHECK_MODULES([QMIF], [qmi-framework])
    AC_SUBST([QMIF_CFLAGS])
    AC_SUBST([QMIF_LIBS])

    PKG_CHECK_MODULES([PDMAPPER], [pdmapper])
    AC_SUBST([PDMAPPER_CFLAGS])
    AC_SUBST([PDMAPPER_LIBS])

    PKG_CHECK_MODULES([PDNOTIFIER], [pdnotifier])
    AC_SUBST([PDNOTIFIER_CFLAGS])
    AC_SUBST([PDNOTIFIER_LIBS])
fi

AC_ARG_WITH([mcs],
    AS_HELP_STRING([Enable MCS support (default is no)]),
    [with_mcs=$withval],
    [with_mcs=no])
AM_CONDITIONAL([MCS_ENABLED], [test "x${with_mcs}" = "xyes"])

AC_ARG_WITH([ats_data_logging],
    AS_HELP_STRING([Use ATS data logging using Data Logging Service(DLS) (default is yes)]),
    [with_ats_data_logging=$withval],
    [with_ats_data_logging=yes])
AM_CONDITIONAL([USES_ATS_DATA_LOGGING], [test "x${with_ats_data_logging}" = "xyes"])

AC_CONFIG_FILES(
Makefile
spf/Makefile
ar_osal/Makefile
ar_util/Makefile
acdb/Makefile
acdb/ats/Makefile
gpr/Makefile
gsl/Makefile
spf/spf.pc
ar_osal/ar_osal.pc
ar_util/ar_util.pc
acdb/acdb.pc
acdb/ats/ats.pc
gpr/gpr.pc
gsl/gsl.pc
)

AC_OUTPUT
