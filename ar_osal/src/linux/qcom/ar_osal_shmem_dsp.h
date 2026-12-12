/**
 *
 * \file ar_osal_shmem.c
 *
 * \brief
 *      Defines public APIs for shared memory allocation for DSP.
 * \copyright
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#include <stdbool.h>
#include <stdatomic.h>
#include "ar_osal_shmem.h" // Public API
#include "ar_osal_error.h" // Error codes
#include "ar_osal_log.h"
#define AR_OSAL_SHMEM_LOG_TAG "COSH"

// DSP backend (ar_osal_shmem_dsp.c)
int32_t ar_shmem_dsp_init(void);
/*
 * Internal to libar-osal, not exported. Keeping it hidden leaves the ABI of
 * the library unchanged.
 */
__attribute__((visibility("hidden")))
int32_t ar_shmem_dsp_init_v2(uint32_t num_master_procs, const uint32_t *master_procs);
int32_t ar_shmem_dsp_alloc(ar_shmem_info *info);
int32_t ar_shmem_dsp_free(ar_shmem_info *info);
int32_t ar_shmem_dsp_map(ar_shmem_info *info);
int32_t ar_shmem_dsp_unmap(ar_shmem_info *info);
int32_t ar_shmem_dsp_hyp_assign_phys(ar_shmem_hyp_assign_phys_info *info);
int32_t ar_shmem_dsp_deinit(void);
