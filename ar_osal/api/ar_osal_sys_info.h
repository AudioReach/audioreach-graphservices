#ifndef AR_OSAL_SYS_INFO_H
#define AR_OSAL_SYS_INFO_H

/**
 * \file ar_osal_sys_info.h
 * \brief
 *      This file contains APIs to query properties of the platform
 *      the software is running on.
 * \copyright
 *  Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 *  SPDX-License-Identifier: BSD-3-Clause
 */

#ifdef __cplusplus
extern "C" {
#endif /*__cplusplus*/
#include "ar_osal_types.h"

    /**
    Tells whether this is a debuggable build. On Android it reads
    ro.debuggable; elsewhere it is set at build time and defaults to FALSE.

    @return
    TRUE  -- Debuggable build.
    FALSE -- Production build, or the platform cannot tell.

    @dependencies
    None. @newpage
    */
    bool_t ar_osal_sys_is_debuggable(void);

#ifdef __cplusplus
}
#endif /*__cplusplus*/

#endif /* #ifndef AR_OSAL_SYS_INFO_H */
