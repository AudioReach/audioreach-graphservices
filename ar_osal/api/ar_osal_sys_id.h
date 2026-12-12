#ifndef AR_OSAL_SYS_ID_H
#define AR_OSAL_SYS_ID_H

/**
 * \file ar_osal_sys_id.h
 * \brief
 *        Defines Supported Sub-System IDs.
 * \copyright
 *  Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 *  SPDX-License-Identifier: BSD-3-Clause
 */

#ifdef __cplusplus
extern "C" {
#endif /*__cplusplus*/


/**
* Invalid sub system
*/
#define AR_SUB_SYS_ID_INVALID         0
/**
* Used for MODEM DSP sub system
 */
#define AR_MODEM_DSP                 1
/**
* Used for ADSP sub system
*/
#define AR_AUDIO_DSP                 2
/**
* Used for AP sub system
*/
#define AR_APSS                      3
/**
* Used for SENSOR DSP sub system
*/
#define AR_SENSOR_DSP                4
/**
* Used for COMPUTE DSP sub system
*/
#define AR_COMPUTE_DSP               5
/**
* Used for Companion chip DSP (CC_DSP) sub system
*/
#define AR_CC_DSP                    6
/**
* Used for APSS2 sub system
*/
#define AR_APSS2                     0xC

/**
* First sub system ID
*/
#define AR_SUB_SYS_ID_FIRST    AR_MODEM_DSP
/**
* Last sub system ID
*/
#define AR_SUB_SYS_ID_LAST     AR_APSS2

/**
* Bit masks representing the subsystem IDs. Update when subystem gets
* added or removed.
*/
#define AR_SUB_SYS_IDS_MASK 0x83F

/**
* Deprecated: build time default master proc. GSL no longer uses it, the
* default master proc is taken from the MDF data in ACDB at runtime, see
* gsl_mdf_utils_get_default_master_proc(). It is only kept for existing users
* and for the legacy ar_shmem_dsp_init().
*/
#ifdef MDSP_PROC
#define AR_DEFAULT_DSP AR_MODEM_DSP
#else
#define AR_DEFAULT_DSP AR_AUDIO_DSP
#endif

#ifdef __cplusplus
}
#endif /*__cplusplus*/

#endif //AR_OSAL_SYS_ID_H
