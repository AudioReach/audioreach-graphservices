/**
 * \file ar_osal_sys_info.c
 *
 * \brief
 *      This file has implementation of the platform information APIs.
 *
 * \copyright
 *  Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 *  SPDX-License-Identifier: BSD-3-Clause
 */

#include "ar_osal_sys_info.h"
#if defined(__ANDROID__)
#include <sys/system_properties.h>
#endif

/* Build time answer for platforms without a runtime source. Fail closed. */
#ifndef AR_OSAL_DEBUGGABLE_DEFAULT
#define AR_OSAL_DEBUGGABLE_DEFAULT 0
#endif

bool_t ar_osal_sys_is_debuggable(void)
{
#if defined(__ANDROID__)
    char value[PROP_VALUE_MAX] = { 0 };

    if (__system_property_get("ro.debuggable", value) < 1)
        return FALSE;

    return (value[0] == '1' && value[1] == '\0') ? TRUE : FALSE;
#else
    /* No runtime source here: build time decision, FALSE unless opted in. */
    return AR_OSAL_DEBUGGABLE_DEFAULT ? TRUE : FALSE;
#endif
}
