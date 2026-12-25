pkgconfigdir = $(libdir)/pkgconfig
pkgconfig_DATA = ar_osal.pc
EXTRA_DIST = $(pkgconfig_DATA)

AM_CFLAGS = -Wall -Wno-pointer-to-int-cast -Wno-error=unused-function \
            -Wno-error=unused-label
AM_CFLAGS += -D__unused=__attribute__\(\(__unused__\)\) -DLINUX_ENABLED

AM_CFLAGS += -I$(srcdir)/api
if DEBUGGABLE_BUILD
AM_CFLAGS += -DAR_OSAL_DEBUGGABLE_DEFAULT=1
endif

osal_sources = ./api/ar_osal_error.h \
               ./api/ar_osal_file_io.h \
               ./api/ar_osal_heap.h \
               ./api/ar_osal_log.h \
               ./api/ar_osal_mem_op.h \
               ./api/ar_osal_mutex.h \
               ./api/ar_osal_servreg.h \
               ./api/ar_osal_shmem.h \
               ./api/ar_osal_signal.h \
               ./api/ar_osal_sleep.h \
               ./api/ar_osal_string.h \
               ./api/ar_osal_sys_id.h \
               ./api/ar_osal_sys_info.h \
               ./api/ar_osal_thread.h \
               ./api/ar_osal_timer.h \
               ./api/ar_osal_types.h

osal_c_sources = ./src/linux/ar_osal_file_io.c \
                 ./src/linux/ar_osal_heap.c \
                 ./src/linux/ar_osal_log.c \
                 ./src/linux/ar_osal_mem_op.c \
                 ./src/linux/ar_osal_mutex.c \
                 ./src/linux/ar_osal_signal.c \
                 ./src/linux/ar_osal_sleep.c \
                 ./src/linux/ar_osal_string.c \
                 ./src/linux/ar_osal_sys_info.c \
                 ./src/linux/ar_osal_thread.c \
                 ./src/linux/ar_osal_timer.c \
                 ./src/linux/qcom/ar_osal_servreg.c \
                 ./src/linux/qcom/dyn_pd/ar_osal_dyn_pd.c

if ARGS_VENDOR_QCOM
if AUDIO_DMA_SUPPORT
osal_c_sources += ./src/linux/qcom/ar_osal_shmem_db.c \
                  ./src/linux/qcom/ar_osal_shmem.c \
                  ./src/linux/qcom/ar_osal_shmem_ap.c
else # Use ion based shmem implementation.
osal_c_sources += ./src/linux/qcom/ar_osal_shmem_ion.c
endif
else #!ARGS_VENDOR_QCOM

if AUDIO_DMA_SUPPORT
osal_c_sources += ./src/linux/ar_osal_shmem_phy.c
else
# Use virtual memory based shmem implementation
osal_c_sources += ./src/linux/ar_osal_shmem_virtual.c
endif
endif

if USE_DUMMY_DIAG
AM_CFLAGS += -I$(top_srcdir)/acdb/ats/transports/diag/linux/inc/
osal_c_sources += ./src/linux/ar_osal_stub_log_pkt_op.c
else
osal_c_sources += ./src/linux/qcom/ar_osal_log_pkt_op.c
endif

if LIBDIAG_HEADERS
AM_CFLAGS += -DUSE_LIBDIAG_HEADERS
endif

if MDSP_PROC
AM_CFLAGS += -DMDSP_PROC
endif

if ARGS_USE_SYSLOG
AM_CFLAGS += -DAR_OSAL_USE_SYSLOG
endif

if KERNEL_HEADER
AM_CFLAGS += -DMSM_AUDIO_CUSTOM_STACK
endif

libar_osal_la_LIBADD = -lrt -lpthread

if USE_PD_NOTIFIER
AM_CFLAGS += @QMIF_CFLAGS@ @PDMAPPER_CFLAGS@ @PDNOTIFIER_CFLAGS@
libar_osal_la_LIBADD += @QMIF_LIBS@ @PDMAPPER_LIBS@ @PDNOTIFIER_LIBS@
AM_CFLAGS += -DAR_OSAL_USE_PD_NOTIFIER
endif

if AUDIO_DYNAMIC_PD_ENABLED
osal_c_sources += ./src/linux/qcom/dyn_pd/cdsp_dyn_pd_stub.c
AM_CFLAGS += -DAR_OSAL_USE_DYNAMIC_PD $(FASTRPC_CFLAGS)
libar_osal_la_LIBADD += $(FASTRPC_LIBS) -ladsprpc
endif

if CUTILS_SUPPORTED
libar_osal_la_LIBADD += -lcutils -llog
AM_CFLAGS += -DAR_OSAL_USE_CUTILS
endif

if ION_DRIVER_NOT_SUPPORTED
AM_CFLAGS += -DION_DRIVER_UNSUPPORTED
endif

if USE_GLIB
libar_osal_la_LIBADD += $(GLIB_LIBS)
AM_CFLAGS += $(GLIB_CFLAGS) -D_GNU_SOURCE -include glib.h
endif

if USE_G_STR_FUNC
AM_CFLAGS += -Dstrlcpy=g_strlcpy -Dstrlcat=g_strlcat
endif

if USE_DUMMY_DIAG
#dummy diag, do not link real diag libs
else
libar_osal_la_LIBADD += -ldiag
endif

lib_includedir = $(includedir)
lib_include_HEADERS = $(osal_sources)
lib_LTLIBRARIES = libar-osal.la
libar_osal_la_CC = @CC@
libar_osal_la_SOURCES = $(osal_c_sources)
libar_osal_la_CFLAGS = $(AM_CFLAGS) @DIAG_CFLAGS@

if LIBION_SUPPORTED
libar_osal_la_LIBADD += -lion
libar_osal_la_CFLAGS += @LIBION_CFLAGS@
endif

libar_osal_la_LDFLAGS = -shared -version-number @LT_VERSION_NUMBER@
