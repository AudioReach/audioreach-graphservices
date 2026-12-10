/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 */

#ifndef MCS_AGM_TYPES_H
#define MCS_AGM_TYPES_H

/*
 * The few AGM definitions libmcs needs to build the "PCM<n> metadata",
 * "control" and "setParam" mixer payloads of the AGM ALSA plugin.
 *
 * They are kept local so graphservices does not build-depend on AGM
 * (audioreach-graphmgr), which itself depends on graphservices. The layout
 * and values are the ABI of the AGM mixer controls and must stay in sync
 * with <agm/agm_api.h>.
 */

#include <stdint.h>

/* struct agm_key_value in agm_api.h */
struct agm_key_value {
    uint32_t key;   /**< key */
    uint32_t value; /**< value */
};

/* struct prop_data in agm_api.h */
struct prop_data {
    uint32_t prop_id;
    uint32_t num_values;
    uint32_t values[];
};

/* enum agm_data_format in agm_api.h */
#define AGM_DATA_FORMAT_FIXED_POINT 1

#endif /* MCS_AGM_TYPES_H */
