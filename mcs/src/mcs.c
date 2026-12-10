/*
 * Copyright (c) 2019, The Linux Foundation. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *     * Redistributions of source code must retain the above copyright
 *       notice, this list of conditions and the following disclaimer.
 *     * Redistributions in binary form must reproduce the above
 *       copyright notice, this list of conditions and the following
 *       disclaimer in the documentation and/or other materials provided
 *       with the distribution.
 *     * Neither the name of The Linux Foundation nor the names of its
 *       contributors may be used to endorse or promote products derived
 *       from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED "AS IS" AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NON-INFRINGEMENT
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
 * OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
 * IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * Changes from Qualcomm Technologies, Inc. are provided under the following license:
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 */
 
#define LOG_TAG "MCS"

#include <tinyalsa/asoundlib.h>
#include <sound/asound.h>
#include "mcs.h"
#include "mcs_api.h"
#include <unistd.h>
#include <errno.h>
#include "mcs_agm_types.h"
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <limits.h>
#include <audio_route/audio_route.h>
#include <expat.h>
#include "list.h"

#if defined(__ANDROID__) || defined(MCS_ANDROID_PROPERTIES)
#include <cutils/properties.h>
#define MCS_HAS_ANDROID_PROPERTIES 1
#endif

/*
 * Only the MCS entry points are exported (the library is built with
 * -fvisibility=hidden). libmcs is dlopen()ed by libar-ats, which itself
 * defines mcs_init/mcs_stream_cmd/ats_mcs_deinit, so every internal symbol
 * must stay private to avoid interposition inside the host process.
 */
#define MCS_EXPORT __attribute__((visibility("default")))

#define MAX_SESSIONS 16
#define NO_OF_BUFS 4
#define REC_BUF_SIZE 1920
#define BUFFER_COUNT 32
#define SNDCARD 100
#define MAX_SND_CARD 10
#define MAX_RETRY_CNT 20
#define SND_CARD_VIRTUAL 100
#define SND_CARD_VIRTUAL_NATIVE 101
#define MIXER_FILE_DELIMITER "_"
#define MIXER_FILE_EXT ".xml"
#define MIXER_PATH_MAX_LENGTH 256
#define HW_INFO_ARRAY_MAX_SIZE 32
#define VENDOR_CONFIG_PATH_MAX_LENGTH 128
#define XML_PATH_EXTN_MAX_SIZE 80
#define MCS_MAX_KVPS 64

#define ADEV_INFO_XMLFILE_BASE_STRING_NAME "mcs_defs"
#define XML_FILE_DELIMITER "_"
#define XML_FILE_EXT ".xml"
#define XML_PATH_MAX_LENGTH 256
#define AUDIO_INTERFACE_RX "QAIF-QAIF_AUD-RX-1"
#define AUDIO_INTERFACE_TX "CODEC_DMA-QAIF-TX-10"
#define AUDIO_INTERFACE_VI_TX "QAIF-QAIF_AUD-TX-1"
#define PARAM_ID_MFC_OUTPUT_MEDIA_FORMAT 0x08001024

/* Environment override for the directory holding mixer_paths / mcs_defs */
#define MCS_CONFIG_PATH_ENV "MCS_CONFIG_PATH"

#ifndef MCS_DEFAULT_CONFIG_PATH
#if defined(MCS_HAS_ANDROID_PROPERTIES) && !defined(LINUX_ENABLED) && !defined(FEATURE_IPQ_OPENWRT)
#define MCS_DEFAULT_CONFIG_PATH "/vendor/etc"
#else
#define MCS_DEFAULT_CONFIG_PATH "/etc"
#endif
#endif

/*
 * Mixer paths file base names, tried in order. mixer_paths_<card>.xml is the
 * name PAL uses; mixer_paths_wsa_<card>.xml is the legacy Linux name.
 */
#if defined (LINUX_ENABLED)
static const char * const mixer_xml_base_names[] = { "mixer_paths", "mixer_paths_wsa" };
#else
static const char * const mixer_xml_base_names[] = { "mixer_paths" };
#endif

#define ID_RIFF 0x46464952
#define ID_WAVE 0x45564157
#define ID_FMT  0x20746d66
#define ID_DATA 0x61746164

#define FORMAT_PCM 1

struct mcs_play_ctxt {
    volatile unsigned int cur_state;
    mcs_play_t cur_param;
    ar_fhandle file_handle;
    ar_osal_thread_t tid;
    ar_osal_thread_attr_t tattr;
    void *stream_handle;
    size_t buffer_size;
    size_t data_offset;   /* start of PCM payload in the play file */
    size_t data_size;     /* size of PCM payload in the play file */
    int device;           /* PCM front end id, -1 when not allocated */
    char intf_name[100];
    char snd_device_name[100];
    struct pcm *pcm;
};

struct mcs_rec_ctxt {
    volatile unsigned int cur_state;
    unsigned int dkv;
    mcs_record_t cur_param;
    ar_fhandle file_handle;
    ar_osal_thread_t tid;
    ar_osal_thread_attr_t tattr;
    void *stream_handle;
    size_t buffer_size;
    int device;
    char intf_name[100];
    char snd_device_name[100];
    struct pcm *pcm;
};

typedef struct mcs_play_2_ctxt {
    volatile unsigned int cur_state;
    mcs_play_2_t cur_param;
    ar_fhandle file_handle;
    ar_osal_thread_t tid;
    ar_osal_thread_attr_t tattr;
    void *stream_handle;
    size_t buffer_size;
    size_t data_offset;
    size_t data_size;
    int device;
    char intf_name[100];
    char snd_device_name[100];
    struct pcm *pcm;
} mcs_play_2_ctxt;

typedef struct mcs_rec_2_ctxt {
    volatile unsigned int cur_state;
    unsigned int dkv;
    mcs_record_2_t cur_param;
    ar_fhandle file_handle;
    ar_osal_thread_t tid;
    ar_osal_thread_attr_t tattr;
    void *stream_handle;
    size_t buffer_size;
    int device;
    char intf_name[100];
    char snd_device_name[100];
    struct pcm *pcm;
} mcs_rec_2_ctxt;

struct acdb_mcs {
    struct mcs_play_ctxt* pb_ctxt;
    struct mcs_rec_ctxt* rec_ctxt;
    ar_osal_mutex_t lock;
    struct mixer *mixer;
    struct audio_route* audio_route;
    struct listnode devs_list;
};

typedef struct acdb_mcs_2 {
    struct mcs_play_2_ctxt* pb_ctxt;
    struct mcs_rec_2_ctxt* rec_ctxt;
    struct mixer *mixer;
    struct audio_route* audio_route;
    ar_osal_mutex_t lock;
    struct listnode devs_list;
    uint32_t handle;
} acdb_mcs_2;

struct device_config {
    char name[80];
    unsigned int sample_rate;
    unsigned int channels;
    unsigned int bit_width;
};

struct wav_header {
    uint32_t riff_id;
    uint32_t riff_sz;
    uint32_t riff_fmt;
    uint32_t fmt_id;
    uint32_t fmt_sz;
    uint16_t audio_format;
    uint16_t num_channels;
    uint32_t sample_rate;
    uint32_t byte_rate;
    uint16_t block_align;
    uint16_t bits_per_sample;
    uint32_t data_id;
    uint32_t data_sz;
};

/* Payload of the PARAM_ID_MFC_OUTPUT_MEDIA_FORMAT parameter in the
 Media Format Converter Module. Following this will be the variable payload for channel_map. */
struct param_id_mfc_output_media_fmt_t
{
   int32_t sampling_rate;
   int16_t bit_width;
   int16_t num_channels;
   uint16_t channel_type[0];
}__attribute__((packed));

struct apm_module_param_data_t
{
   uint32_t module_instance_id;
   uint32_t param_id;
   uint32_t param_size;
   uint32_t error_code;
};


struct gsl_module_id_info_entry {
   uint32_t module_id; /**< module id */
   uint32_t module_iid; /**< globally unique module instance id */
};
/**
 * Structure mapping the tag_id to module info (mid and miid)
 */
struct gsl_tag_module_info_entry {
   uint32_t tag_id; /**< tag id of the module */
   uint32_t num_modules; /**< number of modules matching the tag_id */
   struct gsl_module_id_info_entry module_entry[0]; /**< module list */
};

struct gsl_tag_module_info {
   uint32_t num_tags; /**< number of tags */
   struct gsl_tag_module_info_entry tag_module_entry[0];
      /**< variable payload of type struct gsl_tag_module_info_entry */
};

#define PADDING_8BYTE_ALIGN(x)  ((((x) + 7) & 7) ^ 7)

static struct acdb_mcs *mcs_info;
static struct acdb_mcs_2 mcs_info_2[MAX_SESSIONS];
static struct mixer *audio_mixer = NULL;
static char adev_info_xml_file[XML_PATH_MAX_LENGTH] = {0};
static ar_osal_mutex_t general_lock;
static ar_osal_mutex_t fe_lock;
static bool is_native_snd_card = true;

/*
 * PCM front ends (virtual card FEs) owned by MCS.
 * The FEs must not be used by any other client of AGM in the same system
 * (e.g. PAL), otherwise sessions collide. The defaults are the legacy
 * values; a target overrides them with
 *     <mcs_fe_ids playback="110" record="111"/>
 * in mcs_defs_<card>.xml, kept in sync with PAL's "mcs_reserved_fe_ids".
 * The first entry of each list is used by the legacy (v1) PLAY/REC commands.
 */
#define MCS_MAX_FE 8
struct mcs_fe_pool {
    uint32_t ids[MCS_MAX_FE];
    bool in_use[MCS_MAX_FE];
    uint32_t count;
    uint32_t v1_id;
};

static const struct mcs_fe_pool default_pb_fe_pool = { {100, 102, 110}, {false}, 3, 110 };
static const struct mcs_fe_pool default_rec_fe_pool = { {111, 101, 112}, {false}, 3, 111 };
static struct mcs_fe_pool pb_fe_pool;
static struct mcs_fe_pool rec_fe_pool;

enum pcm_channel_map
{
   PCM_CHANNEL_L = 1,
   PCM_CHANNEL_R = 2,
   PCM_CHANNEL_C = 3,
   PCM_CHANNEL_LS = 4,
   PCM_CHANNEL_RS = 5,
   PCM_CHANNEL_LFE = 6,
   PCM_CHANNEL_CS = 7,
   PCM_CHANNEL_CB = PCM_CHANNEL_CS,
   PCM_CHANNEL_LB = 8,
   PCM_CHANNEL_RB = 9,
};

enum {
    MCS_STATE_IDLE,
    MCS_STATE_RUNNING,
    MCS_STATE_STOPPING
};

enum dir{
    PLAYBACK,
    CAPTURE,
    LOOPBACK,
};

enum stream_type {
    STREAM_PCM,
    STREAM_COMPRESS,
};

enum xml_tags_t {
    TAG_ROOT,
    TAG_DEVICE,
    TAG_USECASE
};

struct platform_xml_data{
    char data_buf[1024];
    size_t offs;
    enum xml_tags_t tag;
};

struct mcs_cal_key {
    struct listnode list_node;
    struct agm_key_value ckv;
};

struct usecase_def {
    struct listnode list_node;
    uint32_t stream_type;
    struct listnode ckv_list;
};

/* used when a <usecase> in mcs_defs xml lists no <ckv> */
static struct agm_key_value default_ckv_list[] = {{VOLUME, LEVEL_0}};

struct mcs_dev_def {
    struct listnode list_node;
    int32_t key_value;
    char snd_device_name[32];
    char back_end_name[32];
    struct listnode usecase_list;
};

static int parse_and_update_audio_defs(char* adev_info_xml_file);
static void start_tag(void *userdata, const XML_Char *tag_name,
    const XML_Char **attr);
static void end_tag(void *userdata, const XML_Char *tag_name);
static void handle_data(void *userdata, const char *s, int len);
static void process_device_data(struct platform_xml_data *data,const XML_Char *tag_name);
static void process_usecase_data(struct platform_xml_data *data,const XML_Char *tag_name);
static void configure_device_list();
static void configure_usecase_list();
static void process_cal_data(struct platform_xml_data *data, const XML_Char **attr, const XML_Char *tag_name);
static int32_t convert_char_to_hex(char* num);
static void remove_spaces_from_string(char* str);
static void free_devs_list(void);
static void getVendorConfigPath(char* config_file_path, int path_size);

static int set_device_media_config(struct mixer *mixer, unsigned int channels,
                unsigned int rate, unsigned int bits, char *intf_name);
static int set_metadata(struct mixer *mixer, int device, uint32_t dev_kv,
                uint32_t usecase, enum stream_type stype,
                const mcs_key_vector_t *gkv, const mcs_key_vector_t *ckv_in);
static int connect_audio_intf_to_stream(struct mixer *mixer, unsigned int device,
                char *intf_name, enum stream_type stype, bool connect);

/*
 * Reserve a free mcs_info_2[] slot. Returns its index; the handle reported
 * to the client is index + 1 so that 0 keeps meaning "no handle"
 * (see mcs_multi_play_rec_handle_t).
 */
static int32_t get_available_mcs_info_2_struct_pointer(void)
{
    ar_osal_mutex_lock(general_lock);
    int32_t i = 0;
    while (i < MAX_SESSIONS)
    {
        if (mcs_info_2[i].handle == 0) {
            AR_LOG_INFO(LOG_TAG, "Available Handle index : %d", i);
            mcs_info_2[i].handle = i + 1;
            ar_osal_mutex_unlock (general_lock);
            return i;
        }
        i++;
    }
    AR_LOG_ERR(LOG_TAG, "No Handle available");
    ar_osal_mutex_unlock(general_lock);
    return -1;
}

/* Map a client handle back to the mcs_info_2[] index, -1 if not active */
static int32_t mcs_handle_to_index(uint32_t handle)
{
    if (handle == 0 || handle > MAX_SESSIONS)
        return -1;
    if (mcs_info_2[handle - 1].handle != handle)
        return -1;
    return (int32_t)(handle - 1);
}

/*This func will be used to set custom tagdata onto the gecko graph.
 *Tagdata refers to stream or stream device related parameter payload which includes info like:
 **InstanceID, ParamID, size, errorcode, param_payload*/
static int set_tagdata(struct mixer *mixer, int device, void* payload, int size)
{
    char mixer_str[32];
    struct mixer_ctl* ctl;
    int ret = 0;

    snprintf(mixer_str, sizeof(mixer_str), "PCM%d setParam", device);

    ctl = mixer_get_ctl_by_name(mixer, mixer_str);
    if (!ctl) {
        AR_LOG_ERR(LOG_TAG, "Invalid mixer control: %s\n", mixer_str);
        return -ENOENT;
    }

    ret = mixer_ctl_set_array(ctl, payload, size);
    if (ret) {
        AR_LOG_ERR(LOG_TAG, "Failed to set tag data, ret %d", ret);
    } else {
        AR_LOG_INFO(LOG_TAG, "Successfully set tag data");
    }
    return ret;
}

static unsigned int  bits_to_alsa_format(unsigned int bits)
{
    switch (bits) {
    case 32:
        return SNDRV_PCM_FORMAT_S32_LE;
    case 8:
        return SNDRV_PCM_FORMAT_S8;
    case 24:
        return SNDRV_PCM_FORMAT_S24_3LE;
    default:
    case 16:
        return SNDRV_PCM_FORMAT_S16_LE;
    };
}

static void getFileNameExtn(const char* in_snd_card_name, char *file_name_extn,
                            char* file_name_extn_wo_variant)
{
    /* Sound card name follows below mentioned convention:
       <target name>-<form factor>-<variant>-snd-card.
    */
    char *snd_card_name = NULL;
    char *tmp = NULL;
    char *card_sub_str = NULL;

    snd_card_name = strdup(in_snd_card_name);

    if (snd_card_name == NULL) {
        AR_LOG_ERR(LOG_TAG,"snd_card_name passed is NULL");
        goto err;
    }

   card_sub_str = strtok_r(snd_card_name, "-", &tmp);
    if (card_sub_str == NULL) {
        AR_LOG_ERR(LOG_TAG,"called on invalid snd card name");
        goto err;
    }
    strlcat(file_name_extn,card_sub_str, XML_PATH_EXTN_MAX_SIZE);

    while ((card_sub_str = strtok_r(NULL, "-", &tmp))) {
           if (strncmp(card_sub_str, "snd", strlen("snd"))) {
               strlcpy(file_name_extn_wo_variant, file_name_extn, XML_PATH_EXTN_MAX_SIZE);
               strlcat(file_name_extn, MIXER_FILE_DELIMITER, XML_PATH_EXTN_MAX_SIZE);
               strlcat(file_name_extn, card_sub_str, XML_PATH_EXTN_MAX_SIZE);
           }
           else
               break;
    }

    AR_LOG_INFO(LOG_TAG,"file path extension(%s)", file_name_extn);
    AR_LOG_INFO(LOG_TAG,"file path extension without variant(%s)",
                           file_name_extn_wo_variant);
err:
    if (snd_card_name)
        free(snd_card_name);

}

static int set_agm_stream_metadata_type(struct mixer *mixer, int device, char *val,
                                       enum stream_type stype)
{
    char mixer_str[32];
    struct mixer_ctl *ctl;

    snprintf(mixer_str, sizeof(mixer_str), "%s%d control",
             stype == STREAM_COMPRESS ? "COMPRESS" : "PCM", device);

    AR_LOG_VERBOSE(LOG_TAG, "%s - mixer -%s-\n", __func__, mixer_str);
    ctl = mixer_get_ctl_by_name(mixer, mixer_str);
    if (!ctl) {
        AR_LOG_ERR(LOG_TAG, "Invalid mixer control: %s\n", mixer_str);
        return -ENOENT;
    }

    return mixer_ctl_set_enum_by_string(ctl, val);
}

static struct mcs_fe_pool *mcs_fe_pool_for(uint32_t dir_key)
{
    if (dir_key == DEVICERX)
        return &pb_fe_pool;
    if (dir_key == DEVICETX)
        return &rec_fe_pool;
    return NULL;
}

/*
 * Reserve a PCM front end for a new session.
 * legacy == true returns the fixed FE of the v1 PLAY/REC commands, otherwise
 * the first free FE in the pool. Returns the FE id, or -1 if none is free.
 */
static int mcs_fe_acquire(uint32_t dir_key, bool legacy)
{
    struct mcs_fe_pool *pool = mcs_fe_pool_for(dir_key);
    int fe = -1;
    uint32_t i;

    if (!pool)
        return -1;

    ar_osal_mutex_lock(fe_lock);
    for (i = 0; i < pool->count; i++) {
        if (legacy && pool->ids[i] != pool->v1_id)
            continue;
        if (pool->in_use[i]) {
            if (legacy)
                break;
            continue;
        }
        pool->in_use[i] = true;
        fe = (int)pool->ids[i];
        break;
    }
    ar_osal_mutex_unlock(fe_lock);

    if (fe < 0) {
        AR_LOG_ERR(LOG_TAG, "No free %s front end available for MCS",
                   dir_key == DEVICERX ? "playback" : "record");
    } else {
        AR_LOG_INFO(LOG_TAG, "Allocated %s front end PCM%d",
                    dir_key == DEVICERX ? "playback" : "record", fe);
    }
    return fe;
}

static void mcs_fe_release(uint32_t dir_key, int fe)
{
    struct mcs_fe_pool *pool = mcs_fe_pool_for(dir_key);
    uint32_t i;

    if (!pool || fe < 0)
        return;

    ar_osal_mutex_lock(fe_lock);
    for (i = 0; i < pool->count; i++) {
        if (pool->ids[i] == (uint32_t)fe)
            pool->in_use[i] = false;
    }
    ar_osal_mutex_unlock(fe_lock);
}

/* Parse a comma separated FE list (e.g. "110,111") into a pool */
static int mcs_fe_pool_parse(struct mcs_fe_pool *pool, const char *list)
{
    struct mcs_fe_pool tmp;
    char buf[128];
    char *tok, *save = NULL, *end = NULL;
    long val;

    memset(&tmp, 0, sizeof(tmp));
    strlcpy(buf, list, sizeof(buf));
    for (tok = strtok_r(buf, ", ", &save); tok; tok = strtok_r(NULL, ", ", &save)) {
        errno = 0;
        val = strtol(tok, &end, 0);
        if (errno || end == tok || *end != '\0' || val < 0 || val > INT_MAX) {
            AR_LOG_ERR(LOG_TAG, "Invalid front end id '%s'", tok);
            return -EINVAL;
        }
        if (tmp.count >= MCS_MAX_FE) {
            AR_LOG_ERR(LOG_TAG, "Too many front end ids, max %d", MCS_MAX_FE);
            return -EINVAL;
        }
        tmp.ids[tmp.count++] = (uint32_t)val;
    }
    if (tmp.count == 0)
        return -EINVAL;

    tmp.v1_id = tmp.ids[0];
    *pool = tmp;
    return 0;
}

/* Find the device key value of the given type (DEVICERX/DEVICETX/...) in a GKV */
static int mcs_gkv_find(const mcs_key_vector_t *gkv, uint32_t key, uint32_t *value)
{
    uint32_t i;

    if (!gkv || !gkv->kvp)
        return -EINVAL;
    for (i = 0; i < gkv->num_kvps; i++) {
        if (gkv->kvp[i].key == key) {
            if (value)
                *value = gkv->kvp[i].value;
            return 0;
        }
    }
    return -ENOENT;
}

static int mcs_validate_kv(const mcs_key_vector_t *kv, bool allow_empty)
{
    if (!kv)
        return -EINVAL;
    if (kv->num_kvps == 0)
        return allow_empty ? 0 : -EINVAL;
    if (!kv->kvp || kv->num_kvps > MCS_MAX_KVPS)
        return -EINVAL;
    return 0;
}

static int mcs_get_snd_device_name(uint32_t key_value, char *intf_name, int channels, uint8_t ch_mask)
{
    if(!list_empty(&mcs_info->devs_list)) {
        struct listnode *pv_pair_node;
        struct mcs_dev_def *pv_pair;
        list_for_each(pv_pair_node, &mcs_info->devs_list) {
            pv_pair = node_to_item(pv_pair_node, struct mcs_dev_def, list_node);
            if(pv_pair->key_value == key_value) {
                strlcpy(intf_name, pv_pair->snd_device_name, strlen(pv_pair->snd_device_name)+1);
                return 0;
            }
        }
        return -1;
    }

    if (key_value == SPEAKER) {
        strlcpy(intf_name, "speaker-prot", 13);
        return 0;
    } else if (key_value == HANDSETMIC) {
        if (channels == 1)
            strlcpy(intf_name, "handset-mic", 12);
        else if (channels == 2)
            strlcpy(intf_name, "handset-dmic-endfire", 21);
        else if (channels == 3)
            strlcpy(intf_name, "three-mic", 12);
        else if (channels == 4)
            strlcpy(intf_name, "quad-mic", 9);
        return 0;
    } else if (key_value == HEADPHONES ) {
        strlcpy(intf_name, "headphones", 11);
        return 0;
    } else if (key_value == SPEAKER_MIC ) {
        strlcpy(intf_name, "speaker-mic", 12);
        return 0;
    } else if (key_value == VI_TX ) {
        if (channels == 1) {
            if (ch_mask == 1) {
                strlcpy(intf_name, "vi-feedback-mono-1", 19);
            } else if (ch_mask == 2) {
                strlcpy(intf_name, "vi-feedback-mono-2", 19);
            } else {
                AR_LOG_ERR(LOG_TAG,"Incorrect channel mask : %d for channel 1", ch_mask);
                return -1;
            }
        } else if (channels == 2) {
            strlcpy(intf_name, "vi-feedback", 12);
        } else {
            AR_LOG_ERR(LOG_TAG,"Incorrect channel number : %d", channels);
            return -1;
        }
        return 0;
    } else if (key_value == HEADPHONE_MIC ) {
        strlcpy(intf_name, "headset-mic", 12);
        return 0;
    }
    return -1;
}

static int mcs_get_intf_name(uint32_t key_value, char *intf_name)
{
    if(!list_empty(&mcs_info->devs_list)) {
        struct listnode *pv_pair_node;
        struct mcs_dev_def *pv_pair;
        list_for_each(pv_pair_node, &mcs_info->devs_list) {
            pv_pair = node_to_item(pv_pair_node, struct mcs_dev_def, list_node);
            if(pv_pair->key_value == key_value) {
               strlcpy(intf_name, pv_pair->back_end_name, strlen(pv_pair->back_end_name)+1);
               return 0;
            }
        }
        return -1;
    }

    if (key_value == SPEAKER) {
        strlcpy(intf_name, AUDIO_INTERFACE_RX, strlen(AUDIO_INTERFACE_RX) + 1);
        return 0;
    } else if (key_value == HANDSETMIC) {
        strlcpy(intf_name, AUDIO_INTERFACE_TX, strlen(AUDIO_INTERFACE_TX) + 1);
        return 0;
    } else if (key_value == VI_TX) {
        strlcpy(intf_name, AUDIO_INTERFACE_VI_TX,
                        strlen(AUDIO_INTERFACE_VI_TX) + 1);
        return 0;
    } else if (key_value == HEADPHONES) {
        strlcpy(intf_name, "CODEC_DMA-QAIF-RX-7",
                        strlen("CODEC_DMA-QAIF-RX-7") + 1);
        return 0;
    } else if (key_value == SPEAKER_MIC) {
        strlcpy(intf_name, AUDIO_INTERFACE_TX, strlen(AUDIO_INTERFACE_TX) + 1);
        return 0;
    } else if (key_value == HEADPHONE_MIC) {
        strlcpy(intf_name, AUDIO_INTERFACE_TX, strlen(AUDIO_INTERFACE_TX) + 1);
        return 0;
    }
    AR_LOG_ERR(LOG_TAG,"Invalid Key_value:%d\n", key_value);
    return -1;
}

static void mcs_fill_pcm_config(struct pcm_config *config, const mcs_properties_t *sp)
{
    unsigned int bits;

    memset(config, 0, sizeof(*config));
    config->rate = sp->sample_rate ? sp->sample_rate : 48000;
    config->channels = sp->num_channels ? sp->num_channels : 1;
    bits = sp->bit_width ? sp->bit_width : 16;
    config->period_size = 1024;
    config->period_count = 4;

    if (bits == 32)
        config->format = PCM_FORMAT_S32_LE;
    else if (bits == 24)
        config->format = PCM_FORMAT_S24_3LE;
    else
        config->format = PCM_FORMAT_S16_LE;

    config->start_threshold = 0;
    config->stop_threshold = INT_MAX;
    config->silence_threshold = 0;
}

/*
 * Open + start the PCM front end and apply the mixer path of the device.
 * On failure nothing is left open.
 */
static int mcs_pcm_prepare(unsigned int pcm_flags, int device,
                           const mcs_properties_t *sp,
                           struct audio_route *ar, const char *snd_device_name,
                           struct pcm **pcm_out, size_t *buffer_size)
{
    struct pcm_config config;
    struct pcm *pcm;
    unsigned int card = is_native_snd_card ? SND_CARD_VIRTUAL_NATIVE : SND_CARD_VIRTUAL;
    int ret;

    mcs_fill_pcm_config(&config, sp);

    /*
     * Apply the mixer path before the PCM is opened, as PAL does when it
     * opens the device: opening the PCM opens the back end, and codecs
     * such as WSA884x add their SoundWire ports to the stream at back end
     * hw_params according to the path controls. Applied later, the graph
     * runs but the codec gets no data.
     */
    if (ar && snd_device_name && snd_device_name[0])
        audio_route_apply_and_update_path(ar, snd_device_name);

    pcm = pcm_open(card, (unsigned int)device, pcm_flags, &config);
    if (!pcm || !pcm_is_ready(pcm)) {
        AR_LOG_ERR(LOG_TAG, "Unable to open PCM %u,%d (%s)", card, device,
                   pcm ? pcm_get_error(pcm) : "no memory");
        if (pcm)
            pcm_close(pcm);
        if (ar && snd_device_name && snd_device_name[0])
            audio_route_reset_and_update_path(ar, snd_device_name);
        return -EINVAL;
    }

    *buffer_size = pcm_frames_to_bytes(pcm, pcm_get_buffer_size(pcm));

    AR_LOG_INFO(LOG_TAG, "PCM %u,%d %s: %u ch, %u hz, %u bit, buffer %zu bytes",
                card, device, (pcm_flags & PCM_IN) ? "capture" : "playback",
                config.channels, config.rate, pcm_format_to_bits(config.format),
                *buffer_size);

    ret = pcm_start(pcm);
    if (ret < 0) {
        AR_LOG_ERR(LOG_TAG, "pcm_start failed (%s)", pcm_get_error(pcm));
        if (ar && snd_device_name && snd_device_name[0])
            audio_route_reset_and_update_path(ar, snd_device_name);
        pcm_close(pcm);
        return ret;
    }

    *pcm_out = pcm;
    return 0;
}

/*
 * Stop the PCM, disconnect the FE from the back end, close the PCM, reset
 * the mixer path and close the file. Safe to call on a partially prepared
 * context.
 *
 * The FE is disconnected before pcm_close(), as PAL does: closing the AGM
 * session already disconnects its back ends, and a disconnect after that
 * fails with -EALREADY.
 */
static void mcs_stream_close(struct mixer *mixer, int device, char *intf_name,
                             struct pcm **pcm, ar_fhandle *fh,
                             struct audio_route *ar, const char *snd_device_name)
{
    if (*pcm && pcm_stop(*pcm))
        AR_LOG_ERR(LOG_TAG, "stream stop failed");
    if (mixer && device >= 0 && intf_name && intf_name[0])
        connect_audio_intf_to_stream(mixer, (unsigned int)device, intf_name,
                                     STREAM_PCM, false);
    if (*pcm) {
        if (pcm_close(*pcm))
            AR_LOG_ERR(LOG_TAG, "stream close failed");
        *pcm = NULL;
        if (ar && snd_device_name && snd_device_name[0])
            audio_route_reset_and_update_path(ar, snd_device_name);
    }
    if (*fh) {
        ar_fclose(*fh);
        *fh = NULL;
    }
}

/*
 * Locate the PCM payload of the play file. RIFF/WAVE files are walked to the
 * "data" chunk so the header is not played as audio; anything else is
 * treated as raw PCM. On success the file is positioned at the payload.
 */
static int32_t mcs_wav_find_data(ar_fhandle fh, size_t file_size,
                                 size_t *data_off, size_t *data_sz)
{
    uint32_t riff[3];
    uint32_t chunk[2];
    size_t n = 0, off;

    *data_off = 0;
    *data_sz = file_size;

    if (ar_fseek(fh, 0, AR_FSEEK_BEGIN) != 0)
        return AR_EFAILED;

    if (file_size < sizeof(riff) ||
        ar_fread(fh, riff, sizeof(riff), &n) != 0 || n != sizeof(riff) ||
        riff[0] != ID_RIFF || riff[2] != ID_WAVE) {
        AR_LOG_INFO(LOG_TAG, "play file is not RIFF/WAVE, treating as raw PCM");
        return ar_fseek(fh, 0, AR_FSEEK_BEGIN) ? AR_EFAILED : AR_EOK;
    }

    off = sizeof(riff);
    while (off + sizeof(chunk) <= file_size) {
        if (ar_fread(fh, chunk, sizeof(chunk), &n) != 0 || n != sizeof(chunk))
            break;
        off += sizeof(chunk);
        if (chunk[0] == ID_DATA) {
            *data_off = off;
            *data_sz = chunk[1];
            if (*data_sz > file_size - off)
                *data_sz = file_size - off;
            AR_LOG_INFO(LOG_TAG, "wav data offset %zu size %zu", *data_off, *data_sz);
            return AR_EOK;
        }
        /* chunks are word aligned */
        off += (size_t)chunk[1] + (chunk[1] & 1);
        if (off >= file_size || ar_fseek(fh, off, AR_FSEEK_BEGIN) != 0)
            break;
    }

    AR_LOG_ERR(LOG_TAG, "no data chunk found in wav file");
    return AR_EFAILED;
}

static int32_t mcs_open_play_file(ar_fhandle *fh, const char *name,
                                  size_t *data_off, size_t *data_sz)
{
    size_t file_size;
    int32_t ret;

    *fh = NULL;
    ret = ar_fopen(fh, name, AR_FOPEN_READ_ONLY);
    if (ret != 0 || *fh == NULL) {
        AR_LOG_ERR(LOG_TAG, "unable to open play file %s, ret %d", name, ret);
        *fh = NULL;
        return ret ? ret : AR_EFAILED;
    }

    file_size = ar_fsize(*fh);
    if (file_size == 0 || (ssize_t)file_size < 0) {
        AR_LOG_ERR(LOG_TAG, "invalid play file size %zd", (ssize_t)file_size);
        ret = AR_EFAILED;
        goto err;
    }

    ret = mcs_wav_find_data(*fh, file_size, data_off, data_sz);
    if (ret == AR_EOK && *data_sz == 0) {
        AR_LOG_ERR(LOG_TAG, "play file %s has no audio data", name);
        ret = AR_EFAILED;
    }
    if (ret != AR_EOK)
        goto err;
    return AR_EOK;

err:
    ar_fclose(*fh);
    *fh = NULL;
    return ret;
}

static uint64_t mcs_bytes_for_duration(int32_t duration_sec, const mcs_properties_t *sp)
{
    /* same defaults as mcs_fill_pcm_config() */
    uint64_t rate = sp->sample_rate ? sp->sample_rate : 48000;
    uint64_t ch = sp->num_channels ? sp->num_channels : 1;
    uint64_t bits = sp->bit_width ? sp->bit_width : 16;

    if (duration_sec <= 0)
        return 0;
    return (uint64_t)duration_sec * rate * ch * (bits / 8);
}

/*
 * Write the play file to the PCM until the requested duration is reached or
 * the session is stopped. The clip is looped (from its data chunk) when it
 * is shorter than the requested duration. A PCM error (e.g. ADSP SSR or the
 * card going offline) ends the thread; the session is cleaned up on STOP.
 */
static void mcs_play_loop(struct pcm *pcm, ar_fhandle fh, size_t buffer_size,
                          size_t data_off, size_t data_sz, uint64_t total_bytes,
                          volatile unsigned int *state)
{
    char *buffer;
    size_t remaining = data_sz, to_read, num_read = 0;
    uint64_t played = 0;

    if (total_bytes == 0) {
        AR_LOG_ERR(LOG_TAG, "invalid playback duration / media format");
        return;
    }

    buffer = malloc(buffer_size);
    if (!buffer) {
        AR_LOG_ERR(LOG_TAG, "Unable to allocate %zu bytes", buffer_size);
        return;
    }

    AR_LOG_INFO(LOG_TAG, "playing %llu bytes", (unsigned long long)total_bytes);
    while (*state == MCS_STATE_RUNNING && played < total_bytes) {
        if (remaining == 0) {
            if (ar_fseek(fh, data_off, AR_FSEEK_BEGIN) != 0) {
                AR_LOG_ERR(LOG_TAG, "rewind of play file failed");
                break;
            }
            remaining = data_sz;
        }
        to_read = remaining < buffer_size ? remaining : buffer_size;
        if (ar_fread(fh, buffer, to_read, &num_read) != 0 || num_read == 0) {
            AR_LOG_ERR(LOG_TAG, "read of play file failed");
            break;
        }
        remaining -= num_read;

        if (pcm_write(pcm, buffer, num_read)) {
            AR_LOG_ERR(LOG_TAG, "pcm_write failed (%s), stopping playback",
                       pcm_get_error(pcm));
            break;
        }
        played += num_read;
    }
    AR_LOG_INFO(LOG_TAG, "playback thread exit, %llu bytes played",
                (unsigned long long)played);
    free(buffer);
}

static int32_t mcs_record_prepare(struct mcs_rec_ctxt* ctxt)
{
    int32_t ret;

    if (ctxt == NULL)
        return AR_EBADPARAM;

    ctxt->file_handle = NULL;
    if (ctxt->cur_param.write_to_file == 1) {
        ret = ar_fopen(&ctxt->file_handle, ctxt->cur_param.filename,
                       AR_FOPEN_WRITE_ONLY);
        if (ret != 0) {
            AR_LOG_ERR(LOG_TAG, "unable to open record file %s", ctxt->cur_param.filename);
            ctxt->file_handle = NULL;
            return ret;
        }
    }

    ret = mcs_pcm_prepare(PCM_IN, ctxt->device, &ctxt->cur_param.stream_properties,
                          mcs_info->audio_route, ctxt->snd_device_name,
                          &ctxt->pcm, &ctxt->buffer_size);
    if (ret && ctxt->file_handle) {
        ar_fclose(ctxt->file_handle);
        ctxt->file_handle = NULL;
    }
    return ret;
}

static int32_t mcs_play_prepare(struct mcs_play_ctxt* ctxt)
{
    int32_t ret;

    if (ctxt == NULL)
        return AR_EBADPARAM;

    ret = mcs_open_play_file(&ctxt->file_handle, ctxt->cur_param.filename,
                             &ctxt->data_offset, &ctxt->data_size);
    if (ret)
        return ret;

    ret = mcs_pcm_prepare(PCM_OUT, ctxt->device, &ctxt->cur_param.stream_properties,
                          mcs_info->audio_route, ctxt->snd_device_name,
                          &ctxt->pcm, &ctxt->buffer_size);
    if (ret) {
        ar_fclose(ctxt->file_handle);
        ctxt->file_handle = NULL;
    }
    return ret;
}

static int32_t mcs_record_2_prepare(struct mcs_rec_2_ctxt* ctxt, int32_t handle_index)
{
    int32_t ret;

    if (ctxt == NULL)
        return AR_EBADPARAM;

    ctxt->file_handle = NULL;
    if (ctxt->cur_param.write_to_file == 1) {
        ret = ar_fopen(&ctxt->file_handle, ctxt->cur_param.filename,
                       AR_FOPEN_WRITE_ONLY);
        if (ret != 0) {
            AR_LOG_ERR(LOG_TAG, "unable to open record file %s", ctxt->cur_param.filename);
            ctxt->file_handle = NULL;
            return ret;
        }
    }

    ret = mcs_pcm_prepare(PCM_IN, ctxt->device, &ctxt->cur_param.stream_properties,
                          mcs_info_2[handle_index].audio_route, ctxt->snd_device_name,
                          &ctxt->pcm, &ctxt->buffer_size);
    if (ret && ctxt->file_handle) {
        ar_fclose(ctxt->file_handle);
        ctxt->file_handle = NULL;
    }
    return ret;
}

static int32_t mcs_play_2_prepare(mcs_play_2_ctxt* ctxt, int32_t handle_index)
{
    int32_t ret;

    if (ctxt == NULL)
        return AR_EBADPARAM;

    ret = mcs_open_play_file(&ctxt->file_handle, ctxt->cur_param.filename,
                             &ctxt->data_offset, &ctxt->data_size);
    if (ret)
        return ret;

    ret = mcs_pcm_prepare(PCM_OUT, ctxt->device, &ctxt->cur_param.stream_properties,
                          mcs_info_2[handle_index].audio_route, ctxt->snd_device_name,
                          &ctxt->pcm, &ctxt->buffer_size);
    if (ret) {
        ar_fclose(ctxt->file_handle);
        ctxt->file_handle = NULL;
    }
    return ret;
}

static void mcs_play_sample(void *txt)
{
    struct mcs_play_ctxt *ctxt = (struct mcs_play_ctxt *)txt;

    if (ctxt == NULL)
        return;
    mcs_play_loop(ctxt->pcm, ctxt->file_handle, ctxt->buffer_size,
                  ctxt->data_offset, ctxt->data_size,
                  mcs_bytes_for_duration(ctxt->cur_param.playback_duration_sec,
                                         &ctxt->cur_param.stream_properties),
                  &ctxt->cur_state);
}

static void mcs_play_2_sample(void *txt)
{
    mcs_play_2_ctxt *ctxt = (mcs_play_2_ctxt *)txt;

    if (ctxt == NULL)
        return;
    mcs_play_loop(ctxt->pcm, ctxt->file_handle, ctxt->buffer_size,
                  ctxt->data_offset, ctxt->data_size,
                  mcs_bytes_for_duration(ctxt->cur_param.playback_duration_sec,
                                         &ctxt->cur_param.stream_properties),
                  &ctxt->cur_state);
}

static int connect_audio_intf_to_stream(struct mixer *mixer, unsigned int device,
                    char *intf_name, enum stream_type stype, bool connect)
{
    char *stream = "PCM";
    char *control;
    char *mixer_str;
    struct mixer_ctl *ctl;
    int ctl_len = 0;
    int ret = 0;

    if (connect)
        control = "connect";
    else
        control = "disconnect";

    ctl_len = strlen(stream) + 4 + strlen(control) + 1;
    mixer_str = calloc(1, ctl_len);
    if (!mixer_str) {
        AR_LOG_ERR(LOG_TAG, "%s: memory allocation failed.", __func__);
        return -ENOMEM;
    }
    snprintf(mixer_str, ctl_len, "%s%d %s", stream, device, control);

    AR_LOG_VERBOSE(LOG_TAG, "%s - mixer -%s-\n", __func__, mixer_str);
    ctl = mixer_get_ctl_by_name(mixer, mixer_str);
    if (!ctl) {
        AR_LOG_ERR(LOG_TAG, "Invalid mixer control: %s\n", mixer_str);
        free(mixer_str);
        return -ENOENT;
    }

    ret = mixer_ctl_set_enum_by_string(ctl, intf_name);
    free(mixer_str);
    return ret;
}

static int set_device_media_config(struct mixer *mixer, unsigned int channels,
                 unsigned int rate, unsigned int bits, char *intf_name)
{
    char *control = "rate ch fmt";
    char *mixer_str;
    struct mixer_ctl *ctl;
    long media_config[4];
    int ctl_len = 0;
    int ret = 0;

    ctl_len = strlen(intf_name)+1+strlen(control)+1;

    mixer_str = calloc(1, ctl_len);
    if (!mixer_str) {
        AR_LOG_ERR(LOG_TAG, "%s: memory allocation failed.", __func__);
        return -ENOMEM;
    }
    snprintf(mixer_str, ctl_len, "%s %s", intf_name, control);

    AR_LOG_VERBOSE(LOG_TAG, "%s - mixer -%s-\n", __func__, mixer_str);
    ctl = mixer_get_ctl_by_name(mixer, mixer_str);
    if (!ctl) {
        AR_LOG_ERR(LOG_TAG, "Invalid mixer control: %s\n", mixer_str);
        free(mixer_str);
        return -ENOENT;
    }

    media_config[0] = rate;
    media_config[1] = channels;
    media_config[2] = bits_to_alsa_format(bits);
    media_config[3] = AGM_DATA_FORMAT_FIXED_POINT;

    AR_LOG_VERBOSE(LOG_TAG, "%s - %d - %d - %d\n", __func__, media_config[0],
                                             media_config[1], media_config[2]);
    ret = mixer_ctl_set_array(ctl, &media_config,
                                sizeof(media_config)/sizeof(media_config[0]));
    free(mixer_str);
    return ret;
}


/* Find the <usecase> with calibration keys for a device in mcs_defs xml */
static struct usecase_def *mcs_find_usecase(uint32_t dev_kv, uint32_t usecase)
{
    struct listnode *dev_node, *uc_node;
    struct mcs_dev_def *dev;
    struct usecase_def *uc;

    if (!mcs_info)
        return NULL;

    list_for_each(dev_node, &mcs_info->devs_list) {
        dev = node_to_item(dev_node, struct mcs_dev_def, list_node);
        if ((uint32_t)dev->key_value != dev_kv)
            continue;
        list_for_each(uc_node, &dev->usecase_list) {
            uc = node_to_item(uc_node, struct usecase_def, list_node);
            if (uc->stream_type == usecase && !list_empty(&uc->ckv_list))
                return uc;
        }
    }
    return NULL;
}

/*
 * Set "PCM<fe> metadata": the graph key vector from the request and the
 * calibration key vector. ckv_in (v2 commands) is used as is; otherwise the
 * CKV comes from the matching <usecase> in mcs_defs xml or defaults to
 * VOLUME/LEVEL_0.
 */
static int set_metadata(struct mixer *mixer, int device, uint32_t dev_kv,
                        uint32_t usecase, enum stream_type stype,
                        const mcs_key_vector_t *gkv, const mcs_key_vector_t *ckv_in)
{
    char mixer_str[32];
    struct mixer_ctl *ctl;
    uint8_t *metadata = NULL;
    struct agm_key_value *ckv = NULL;
    struct agm_key_value default_ckv = { VOLUME, LEVEL_0 };
    const struct agm_key_value *ckv_src;
    struct usecase_def *uc;
    struct prop_data prop;
    uint32_t num_gkv, num_ckv = 0, gkv_size, ckv_size, total;
    size_t offset = 0;
    int ret;

    if (mcs_validate_kv(gkv, false)) {
        AR_LOG_ERR(LOG_TAG, "invalid graph key vector");
        return -EINVAL;
    }

    ret = set_agm_stream_metadata_type(mixer, device, "ZERO", stype);
    if (ret)
        return ret;

    if (ckv_in) {
        if (mcs_validate_kv(ckv_in, true)) {
            AR_LOG_ERR(LOG_TAG, "invalid calibration key vector");
            return -EINVAL;
        }
        num_ckv = ckv_in->num_kvps;
        ckv_src = (const struct agm_key_value *)ckv_in->kvp;
    } else if ((uc = mcs_find_usecase(dev_kv, usecase)) != NULL) {
        struct listnode *node;
        uint32_t i = 0;

        list_for_each(node, &uc->ckv_list)
            num_ckv++;
        ckv = calloc(num_ckv, sizeof(*ckv));
        if (!ckv)
            return -ENOMEM;
        list_for_each(node, &uc->ckv_list) {
            struct mcs_cal_key *k = node_to_item(node, struct mcs_cal_key, list_node);
            ckv[i++] = k->ckv;
        }
        ckv_src = ckv;
    } else {
        num_ckv = 1;
        ckv_src = &default_ckv;
    }

    num_gkv = gkv->num_kvps;
    gkv_size = num_gkv * sizeof(struct agm_key_value);
    ckv_size = num_ckv * sizeof(struct agm_key_value);
    memset(&prop, 0, sizeof(prop));
    total = sizeof(num_gkv) + gkv_size + sizeof(num_ckv) + ckv_size + sizeof(prop);

    metadata = calloc(1, total);
    if (!metadata) {
        ret = -ENOMEM;
        goto done;
    }

    memcpy(metadata + offset, &num_gkv, sizeof(num_gkv));
    offset += sizeof(num_gkv);
    memcpy(metadata + offset, gkv->kvp, gkv_size);
    offset += gkv_size;
    memcpy(metadata + offset, &num_ckv, sizeof(num_ckv));
    offset += sizeof(num_ckv);
    if (ckv_size)
        memcpy(metadata + offset, ckv_src, ckv_size);
    offset += ckv_size;
    memcpy(metadata + offset, &prop, sizeof(prop));

    snprintf(mixer_str, sizeof(mixer_str), "%s%d metadata",
             stype == STREAM_COMPRESS ? "COMPRESS" : "PCM", device);
    ctl = mixer_get_ctl_by_name(mixer, mixer_str);
    if (!ctl) {
        AR_LOG_ERR(LOG_TAG, "Invalid mixer control: %s\n", mixer_str);
        ret = -ENOENT;
        goto done;
    }
    ret = mixer_ctl_set_array(ctl, metadata, total);
    if (ret)
        AR_LOG_ERR(LOG_TAG, "%s failed, ret %d", mixer_str, ret);

done:
    free(metadata);
    free(ckv);
    return ret;
}

/*
 * Capture from the PCM until stopped or until the requested duration is
 * reached. Only data actually read is written, and the WAV header is
 * finalised with the real payload size.
 */
static void mcs_record_loop(struct pcm *pcm, ar_fhandle fh, bool write_to_file,
                            size_t buffer_size, const mcs_properties_t *sp,
                            int32_t duration_sec, volatile unsigned int *state)
{
    struct wav_header header;
    char *buffer;
    size_t written = 0;
    uint64_t total_bytes = mcs_bytes_for_duration(duration_sec, sp);
    uint64_t bytes_count = 0;
    int ret;

    memset(&header, 0, sizeof(header));
    header.riff_id = ID_RIFF;
    header.riff_fmt = ID_WAVE;
    header.fmt_id = ID_FMT;
    header.fmt_sz = 16;
    header.audio_format = FORMAT_PCM;
    header.num_channels = sp->num_channels ? sp->num_channels : 1;
    header.sample_rate = sp->sample_rate ? sp->sample_rate : 48000;
    header.bits_per_sample = sp->bit_width ? sp->bit_width : 16;
    header.byte_rate = (header.bits_per_sample / 8) * header.num_channels * header.sample_rate;
    header.block_align = header.num_channels * (header.bits_per_sample / 8);
    header.data_id = ID_DATA;

    if (write_to_file && ar_fseek(fh, sizeof(struct wav_header), AR_FSEEK_BEGIN) != 0) {
        AR_LOG_ERR(LOG_TAG, "seek in record file failed");
        return;
    }

    buffer = malloc(buffer_size);
    if (!buffer) {
        AR_LOG_ERR(LOG_TAG, "Unable to allocate %zu bytes", buffer_size);
        return;
    }

    while (*state == MCS_STATE_RUNNING) {
        /* tinyalsa: 0 means the whole buffer was read */
        ret = pcm_read(pcm, buffer, buffer_size);
        if (ret) {
            AR_LOG_ERR(LOG_TAG, "pcm_read failed %d (%s), stopping capture",
                       ret, pcm_get_error(pcm));
            break;
        }
        if (write_to_file) {
            if (ar_fwrite(fh, buffer, buffer_size, &written) != 0 ||
                written != buffer_size) {
                AR_LOG_ERR(LOG_TAG, "write to record file failed");
                bytes_count += written;
                break;
            }
        }
        bytes_count += buffer_size;
        if (total_bytes && bytes_count >= total_bytes)
            break;
    }
    AR_LOG_INFO(LOG_TAG, "capture thread exit, %llu bytes recorded",
                (unsigned long long)bytes_count);

    if (write_to_file) {
        if (bytes_count > UINT32_MAX - sizeof(header))
            bytes_count = UINT32_MAX - sizeof(header);
        header.data_sz = (uint32_t)bytes_count;
        header.riff_sz = header.data_sz + sizeof(header) - 8;
        if (ar_fseek(fh, 0, AR_FSEEK_BEGIN) == 0)
            ar_fwrite(fh, &header, sizeof(struct wav_header), &written);
    }
    free(buffer);
}

static void mcs_record_sample(void *txt)
{
    struct mcs_rec_ctxt *ctxt = (struct mcs_rec_ctxt *)txt;

    if (ctxt == NULL)
        return;
    mcs_record_loop(ctxt->pcm, ctxt->file_handle, ctxt->cur_param.write_to_file == 1,
                    ctxt->buffer_size, &ctxt->cur_param.stream_properties,
                    ctxt->cur_param.record_duration_sec, &ctxt->cur_state);
}

static void mcs_record_2_sample(void *txt)
{
    mcs_rec_2_ctxt *ctxt = (mcs_rec_2_ctxt *)txt;

    if (ctxt == NULL)
        return;
    mcs_record_loop(ctxt->pcm, ctxt->file_handle, ctxt->cur_param.write_to_file == 1,
                    ctxt->buffer_size, &ctxt->cur_param.stream_properties,
                    ctxt->cur_param.record_duration_sec, &ctxt->cur_state);
}

int set_audio_intf_metadata(struct mixer *mixer, char *intf_name, unsigned int dkv,
                                enum dir usecase, int rate, int bitwidth, uint32_t val)
{
    char *control = "metadata";
    struct mixer_ctl *ctl;
    char *mixer_str;
    struct agm_key_value *gkv = NULL, *ckv = NULL;
    struct prop_data *prop = NULL;
    uint8_t *metadata = NULL;
    uint32_t num_gkv = 1, num_ckv = 2, num_props = 0;
    uint32_t gkv_size, ckv_size, prop_size, ckv_index = 0;
    int ctl_len = 0, offset = 0;
    int ret = 0;

    gkv_size = num_gkv * sizeof(struct agm_key_value);
    ckv_size = num_ckv * sizeof(struct agm_key_value);
    prop_size = sizeof(struct prop_data) + (num_props * sizeof(uint32_t));

    metadata = calloc(1, sizeof(num_gkv) + sizeof(num_ckv) + gkv_size + ckv_size + prop_size);
    if (!metadata)
        return -ENOMEM;

    gkv = calloc(num_gkv, sizeof(struct agm_key_value));
    ckv = calloc(num_ckv, sizeof(struct agm_key_value));
    prop = calloc(1, prop_size);
    if (!gkv || !ckv || !prop) {
        if (ckv)
            free(ckv);
        if (gkv)
            free(gkv);
        free(metadata);
        return -ENOMEM;
    }

    if (usecase == PLAYBACK) {
        gkv[0].key = DEVICERX;
        gkv[0].value = dkv ? dkv : SPEAKER;
    }
    else {
        gkv[0].key = DEVICETX;
        gkv[0].value = dkv ? dkv : HANDSETMIC;
    }
    ckv[ckv_index].key = SAMPLINGRATE;
    ckv[ckv_index].value = rate;

    ckv_index++;
    ckv[ckv_index].key = BITWIDTH;
    ckv[ckv_index].value = bitwidth;

    prop->prop_id = 0;  //Update prop_id here
    prop->num_values = num_props;

    memcpy(metadata, &num_gkv, sizeof(num_gkv));
    offset += sizeof(num_gkv);
    memcpy(metadata + offset, gkv, gkv_size);
    offset += gkv_size;
    memcpy(metadata + offset, &num_ckv, sizeof(num_ckv));
    offset += sizeof(num_ckv);
    memcpy(metadata + offset, ckv, ckv_size);
    offset += ckv_size;
    memcpy(metadata + offset, prop, prop_size);

    ctl_len = strlen(intf_name) + 1 + strlen(control) + 1;
    mixer_str = calloc(1, ctl_len);
    if (!mixer_str) {
        free(metadata);
        return -ENOMEM;
    }
    snprintf(mixer_str, ctl_len, "%s %s", intf_name, control);

    ctl = mixer_get_ctl_by_name(mixer, mixer_str);
    if (!ctl) {
        AR_LOG_ERR(LOG_TAG,"Invalid mixer control: %s\n", mixer_str);
        free(gkv);
        free(ckv);
        free(prop);
        free(metadata);
        free(mixer_str);
        return ENOENT;
    }

    ret = mixer_ctl_set_array(ctl, metadata, sizeof(num_gkv) + sizeof(num_ckv) + gkv_size + ckv_size + prop_size);

    free(gkv);
    free(ckv);
    free(prop);
    free(metadata);
    free(mixer_str);
    return ret;
}
int agm_mixer_get_miid(struct mixer *mixer, int device, char *intf_name,
                       enum stream_type stype, int tag_id, uint32_t *miid)
{
    char *stream = "PCM";
    char *control = "getTaggedInfo";
    char *mixer_str;
    struct mixer_ctl *ctl;
    int ctl_len = 0,ret = 0, i;
    void *payload;
    struct gsl_tag_module_info *tag_info;
    struct gsl_tag_module_info_entry *tag_entry;
    int offset = 0;

    ret = set_agm_stream_metadata_type(mixer, device, intf_name, stype);
    if (ret)
        return ret;

    if (stype == STREAM_COMPRESS)
        stream = "COMPRESS";

    ctl_len = strlen(stream) + 4 + strlen(control) + 1;
    mixer_str = calloc(1, ctl_len);
    if (!mixer_str)
        return -ENOMEM;

    snprintf(mixer_str, ctl_len, "%s%d %s", stream, device, control);

    ctl = mixer_get_ctl_by_name(mixer, mixer_str);
    if (!ctl) {
        AR_LOG_ERR(LOG_TAG, "Invalid mixer control: %s\n", mixer_str);
        free(mixer_str);
        return ENOENT;
    }

    payload = calloc(1024, sizeof(char));
    if (!payload) {
        free(mixer_str);
        return -ENOMEM;
    }

    ret = mixer_ctl_get_array(ctl, payload, 1024);
    if (ret < 0) {
        AR_LOG_ERR(LOG_TAG, "Failed to mixer_ctl_get_array\n");
        free(payload);
        free(mixer_str);
        return ret;
    }
    tag_info = payload;
    ret = -1;
    tag_entry = &tag_info->tag_module_entry[0];
    offset = 0;
    for (i = 0; i < tag_info->num_tags; i++) {
        tag_entry += offset/sizeof(struct gsl_tag_module_info_entry);

        offset = sizeof(struct gsl_tag_module_info_entry) + (tag_entry->num_modules * sizeof(struct gsl_module_id_info_entry));
        if (tag_entry->tag_id == tag_id) {
            struct gsl_module_id_info_entry *mod_info_entry;

            if (tag_entry->num_modules) {
                 mod_info_entry = &tag_entry->module_entry[0];
                 *miid = mod_info_entry->module_iid;
                 ret = 0;
                 break;
            }
        }
    }

    free(payload);
    free(mixer_str);
    return ret;
}

void populateChannelMap(uint16_t *pcmChannel, uint8_t numChannel)
{
    if (numChannel == 1) {
        pcmChannel[0] = PCM_CHANNEL_C;
    } else if (numChannel == 2) {
        pcmChannel[0] = PCM_CHANNEL_L;
        pcmChannel[1] = PCM_CHANNEL_R;
    } else if (numChannel == 3) {
        pcmChannel[0] = PCM_CHANNEL_L;
        pcmChannel[1] = PCM_CHANNEL_R;
        pcmChannel[2] = PCM_CHANNEL_C;
    } else if (numChannel == 4) {
        pcmChannel[0] = PCM_CHANNEL_L;
        pcmChannel[1] = PCM_CHANNEL_R;
        pcmChannel[2] = PCM_CHANNEL_LB;
        pcmChannel[3] = PCM_CHANNEL_RB;
    }  else if (numChannel == 5) {
        pcmChannel[0] = PCM_CHANNEL_L;
        pcmChannel[1] = PCM_CHANNEL_R;
        pcmChannel[2] = PCM_CHANNEL_C;
        pcmChannel[3] = PCM_CHANNEL_LB;
        pcmChannel[4] = PCM_CHANNEL_RB;
    }  else if (numChannel == 6) {
        pcmChannel[0] = PCM_CHANNEL_L;
        pcmChannel[1] = PCM_CHANNEL_R;
        pcmChannel[2] = PCM_CHANNEL_C;
        pcmChannel[3] = PCM_CHANNEL_LFE;
        pcmChannel[4] = PCM_CHANNEL_LB;
        pcmChannel[5] = PCM_CHANNEL_RB;
    }  else if (numChannel == 7) {
        pcmChannel[0] = PCM_CHANNEL_L;
        pcmChannel[1] = PCM_CHANNEL_R;
        pcmChannel[2] = PCM_CHANNEL_C;
        pcmChannel[3] = PCM_CHANNEL_LFE;
        pcmChannel[4] = PCM_CHANNEL_LB;
        pcmChannel[5] = PCM_CHANNEL_RB;
        pcmChannel[6] = PCM_CHANNEL_CS;
    }  else if (numChannel == 8) {
        pcmChannel[0] = PCM_CHANNEL_L;
        pcmChannel[1] = PCM_CHANNEL_R;
        pcmChannel[2] = PCM_CHANNEL_C;
        pcmChannel[3] = PCM_CHANNEL_LFE;
        pcmChannel[4] = PCM_CHANNEL_LB;
        pcmChannel[5] = PCM_CHANNEL_RB;
        pcmChannel[6] = PCM_CHANNEL_LS;
        pcmChannel[7] = PCM_CHANNEL_RS;
    }
}

static int agm_mixer_set_param(struct mixer *mixer, int device,
                        enum stream_type stype, void *payload, int size)
{
    char mixer_str[32];
    struct mixer_ctl *ctl;

    snprintf(mixer_str, sizeof(mixer_str), "%s%d setParam",
             stype == STREAM_COMPRESS ? "COMPRESS" : "PCM", device);

    ctl = mixer_get_ctl_by_name(mixer, mixer_str);
    if (!ctl) {
        AR_LOG_ERR(LOG_TAG, "Invalid mixer control: %s\n", mixer_str);
        return -ENOENT;
    }

    return mixer_ctl_set_array(ctl, payload, size);
}

static int configure_mfc(struct mixer *mixer, int device, char *intf_name, int tag,
                  enum stream_type stype, unsigned int rate,
                  unsigned int channels, unsigned int bits)
{
    int ret = 0;
    uint32_t miid = 0;
    struct apm_module_param_data_t* header = NULL;
    struct param_id_mfc_output_media_fmt_t *mfcConf;
    uint16_t* pcmChannel = NULL;
    uint8_t* payloadInfo = NULL;
    size_t payloadSize = 0, padBytes = 0, size;

    ret = agm_mixer_get_miid(mixer, device, intf_name, stype, tag, &miid);
    if (ret) {
        AR_LOG_ERR(LOG_TAG, "%s Get MIID from tag data failed\n", __func__);
        return ret;
    }

    payloadSize = sizeof(struct apm_module_param_data_t) +
                  sizeof(struct param_id_mfc_output_media_fmt_t) +
                  sizeof(uint16_t)*channels;

    padBytes = PADDING_8BYTE_ALIGN(payloadSize);

    payloadInfo = (uint8_t*) calloc(1, payloadSize + padBytes);
    if (!payloadInfo) {
        return -ENOMEM;
    }

    header = (struct apm_module_param_data_t*)payloadInfo;
    mfcConf = (struct param_id_mfc_output_media_fmt_t*)(payloadInfo +
               sizeof(struct apm_module_param_data_t));
    pcmChannel = (uint16_t*)(payloadInfo + sizeof(struct apm_module_param_data_t) +
                                       sizeof(struct param_id_mfc_output_media_fmt_t));

    header->module_instance_id = miid;
    header->param_id = PARAM_ID_MFC_OUTPUT_MEDIA_FORMAT;
    header->error_code = 0x0;
    header->param_size = payloadSize - sizeof(struct apm_module_param_data_t);

    mfcConf->sampling_rate = rate;
    mfcConf->bit_width = bits;
    mfcConf->num_channels = channels;
    populateChannelMap(pcmChannel, channels);
    size = payloadSize + padBytes;

    ret = agm_mixer_set_param(mixer, device, stype, (void *)payloadInfo, (int)size);
    free(payloadInfo);
    return ret;
}

/* Resolve back end / mixer path / media config of a playback request */
static int32_t mcs_play_resolve(const mcs_key_vector_t *gkv,
                                const mcs_properties_t *dev_props,
                                uint32_t *dev_kv, struct device_config *dev,
                                char *intf_name, char *snd_device_name)
{
    dev->sample_rate = 44100;
    dev->channels = 1;
    dev->bit_width = 16;

    if (mcs_gkv_find(gkv, STREAMRX, NULL) == 0) {
        if (dev_props->sample_rate)
            dev->sample_rate = dev_props->sample_rate;
        if (dev_props->bit_width)
            dev->bit_width = dev_props->bit_width;
        if (dev_props->num_channels)
            dev->channels = dev_props->num_channels;
    }

    if (mcs_gkv_find(gkv, DEVICERX, dev_kv)) {
        AR_LOG_ERR(LOG_TAG, "graph key vector has no DEVICERX key");
        return AR_EBADPARAM;
    }
    if (mcs_get_intf_name(*dev_kv, intf_name)) {
        AR_LOG_ERR(LOG_TAG, "no back end defined for device 0x%x", *dev_kv);
        return AR_EFAILED;
    }
    if (mcs_get_snd_device_name(*dev_kv, snd_device_name, dev->channels, 0)) {
        AR_LOG_ERR(LOG_TAG, "no snd device defined for device 0x%x", *dev_kv);
        return AR_EFAILED;
    }
    return AR_EOK;
}

/* Resolve back end / mixer path / media config of a record request */
static int32_t mcs_rec_resolve(const mcs_key_vector_t *gkv,
                               const mcs_properties_t *dev_props,
                               const mcs_properties_t *stream_props,
                               uint32_t *dev_kv, struct device_config *dev,
                               struct device_config *strm,
                               char *intf_name, char *snd_device_name)
{
    uint8_t ch_mask = 0;

    dev->sample_rate = strm->sample_rate = 48000;
    dev->channels = strm->channels = 1;
    dev->bit_width = strm->bit_width = 16;

    if (mcs_gkv_find(gkv, STREAMTX, NULL) == 0) {
        if (stream_props->sample_rate)
            strm->sample_rate = stream_props->sample_rate;
        if (stream_props->bit_width)
            strm->bit_width = stream_props->bit_width;
        if (stream_props->num_channels)
            strm->channels = stream_props->num_channels;
    }

    if (mcs_gkv_find(gkv, DEVICETX, dev_kv)) {
        AR_LOG_ERR(LOG_TAG, "graph key vector has no DEVICETX key");
        return AR_EBADPARAM;
    }
    if (mcs_get_intf_name(*dev_kv, intf_name)) {
        AR_LOG_ERR(LOG_TAG, "no back end defined for device 0x%x", *dev_kv);
        return AR_EFAILED;
    }

    if (dev_props->sample_rate)
        dev->sample_rate = dev_props->sample_rate;
    if (dev_props->bit_width)
        dev->bit_width = dev_props->bit_width;
    if (dev_props->num_channels) {
        dev->channels = dev_props->num_channels;
        if (dev->channels == 1 && dev_props->channel_mapping)
            ch_mask = dev_props->channel_mapping[0];
    }

    if (mcs_get_snd_device_name(*dev_kv, snd_device_name, dev->channels, ch_mask)) {
        AR_LOG_ERR(LOG_TAG, "no snd device defined for device 0x%x", *dev_kv);
        return AR_EFAILED;
    }
    return AR_EOK;
}

static int32_t mcs_play_graph_setup(struct mixer *mixer, int fe, uint32_t dev_kv,
                                    char *intf_name, const struct device_config *dev,
                                    const mcs_key_vector_t *gkv,
                                    const mcs_key_vector_t *ckv,
                                    uint8_t *tag_data, uint32_t tag_data_size)
{
    if (set_device_media_config(mixer, dev->channels, dev->sample_rate,
                                dev->bit_width, intf_name)) {
        AR_LOG_ERR(LOG_TAG, "Failed to set device media config");
        return AR_EFAILED;
    }
    if (set_metadata(mixer, fe, dev_kv, PCM_LL_PLAYBACK, STREAM_PCM, gkv, ckv)) {
        AR_LOG_ERR(LOG_TAG, "Failed to set pcm metadata");
        return AR_EFAILED;
    }
    if (configure_mfc(mixer, fe, intf_name, PER_STREAM_PER_DEVICE_MFC, STREAM_PCM,
                      dev->sample_rate, dev->channels, dev->bit_width))
        AR_LOG_INFO(LOG_TAG, "Failed to configure device mfc");

    if (tag_data && tag_data_size) {
        if (set_tagdata(mixer, fe, tag_data, tag_data_size))
            AR_LOG_ERR(LOG_TAG, "Failed to set tagdata");
    }

    if (connect_audio_intf_to_stream(mixer, fe, intf_name, STREAM_PCM, true)) {
        AR_LOG_ERR(LOG_TAG, "Failed to connect pcm to audio interface");
        return AR_EFAILED;
    }
    return AR_EOK;
}

static int32_t mcs_rec_graph_setup(struct mixer *mixer, int fe, uint32_t dev_kv,
                                   char *intf_name, const struct device_config *dev,
                                   const struct device_config *strm,
                                   const mcs_key_vector_t *gkv,
                                   const mcs_key_vector_t *ckv,
                                   uint8_t *tag_data, uint32_t tag_data_size)
{
    unsigned int mfc_channels = strm->channels;

    if (set_device_media_config(mixer, dev->channels, dev->sample_rate,
                                dev->bit_width, intf_name)) {
        AR_LOG_ERR(LOG_TAG, "Failed to set device media config");
        return AR_EFAILED;
    }
    /* set audio interface metadata mixer control backend_conf.xml */
    if (set_audio_intf_metadata(mixer, intf_name, dev_kv, CAPTURE,
                                dev->sample_rate, dev->bit_width, PCM_RECORD)) {
        AR_LOG_ERR(LOG_TAG, "Failed to set device metadata");
        return AR_EFAILED;
    }
    if (set_metadata(mixer, fe, dev_kv, PCM_RECORD, STREAM_PCM, gkv, ckv)) {
        AR_LOG_ERR(LOG_TAG, "Failed to set pcm metadata");
        return AR_EFAILED;
    }
    if (tag_data && tag_data_size) {
        if (set_tagdata(mixer, fe, tag_data, tag_data_size))
            AR_LOG_ERR(LOG_TAG, "Failed to set tagdata");
    }

    if (strcmp(intf_name, AUDIO_INTERFACE_VI_TX) == 0 || dev_kv == VI_TX)
        mfc_channels = strm->channels / 2 ? strm->channels / 2 : 1;
    if (configure_mfc(mixer, fe, intf_name, TAG_STREAM_MFC, STREAM_PCM,
                      strm->sample_rate, mfc_channels, strm->bit_width))
        AR_LOG_INFO(LOG_TAG, "Failed to configure stream mfc");

    if (connect_audio_intf_to_stream(mixer, fe, intf_name, STREAM_PCM, true)) {
        AR_LOG_ERR(LOG_TAG, "Failed to connect pcm to audio interface");
        return AR_EFAILED;
    }
    return AR_EOK;
}

/*
 * Stop order for every session type: flag STOPPING, join the worker so it
 * no longer touches the PCM/file, then close everything and free the FE.
 */
#define MCS_SESSION_STOP(ctxt, dir_key, mixer, ar)                              \
    do {                                                                        \
        if ((ctxt)->cur_state != MCS_STATE_IDLE) {                              \
            (ctxt)->cur_state = MCS_STATE_STOPPING;                             \
            if ((ctxt)->tid) {                                                  \
                ar_osal_thread_join_destroy((ctxt)->tid);                       \
                (ctxt)->tid = NULL;                                             \
            }                                                                   \
        }                                                                       \
        mcs_stream_close((mixer), (ctxt)->device, (ctxt)->intf_name,            \
                         &(ctxt)->pcm, &(ctxt)->file_handle, (ar),              \
                         (ctxt)->snd_device_name);                              \
        mcs_fe_release((dir_key), (ctxt)->device);                              \
        (ctxt)->device = -1;                                                    \
        (ctxt)->cur_state = MCS_STATE_IDLE;                                     \
    } while (0)

static int32_t process_playback_request(uint8_t cmd,
                                struct mcs_play_ctxt* ctxt,
                                mcs_play_t *param)
{
    struct mixer *mixer = mcs_info->mixer;
    struct audio_route *ar = mcs_info->audio_route;
    struct device_config dev;
    uint32_t dev_kv = 0;
    int32_t ret = AR_EOK;

    if (ctxt == NULL)
        return AR_EBADPARAM;

    switch (cmd) {
    case MCS_START:
        AR_LOG_INFO(LOG_TAG, "MCS Playback start");
        if (param == NULL || mcs_validate_kv(&param->graph_key_vector, false))
            return AR_EBADPARAM;
        if (ctxt->cur_state != MCS_STATE_IDLE) {
            AR_LOG_ERR(LOG_TAG, "playback session already active");
            return AR_EBUSY;
        }
        memcpy(&ctxt->cur_param, param, sizeof(ctxt->cur_param));
        ctxt->cur_param.filename[MCS_MAX_FILENAME_LENGTH - 1] = '\0';

        ret = mcs_play_resolve(&param->graph_key_vector, &param->device_properties,
                               &dev_kv, &dev, ctxt->intf_name, ctxt->snd_device_name);
        if (ret)
            return ret;

        ctxt->device = mcs_fe_acquire(DEVICERX, true);
        if (ctxt->device < 0)
            return AR_ENORESOURCE;

        ret = mcs_play_graph_setup(mixer, ctxt->device, dev_kv, ctxt->intf_name, &dev,
                                   &param->graph_key_vector, NULL, NULL, 0);
        if (ret == AR_EOK)
            ret = mcs_play_prepare(ctxt);
        if (ret == AR_EOK) {
            ctxt->cur_state = MCS_STATE_RUNNING;
            ret = ar_osal_thread_create(&ctxt->tid, &ctxt->tattr,
                                        mcs_play_sample, (void *)ctxt);
            if (ret) {
                AR_LOG_ERR(LOG_TAG, "MCS Playback start thread failed");
                ctxt->tid = NULL;
                ctxt->cur_state = MCS_STATE_IDLE;
            }
        }
        if (ret)
            MCS_SESSION_STOP(ctxt, DEVICERX, mixer, ar);
        break;
    case MCS_STOP:
        AR_LOG_INFO(LOG_TAG, "MCS Playback stop");
        if (ctxt->cur_state != MCS_STATE_IDLE || ctxt->device >= 0)
            MCS_SESSION_STOP(ctxt, DEVICERX, mixer, ar);
        break;
    default:
        AR_LOG_ERR(LOG_TAG, "cmd not found  %x ", cmd);
        ret = AR_EFAILED;
        break;
    }
    return ret;
}

static int32_t process_playback_2_request(uint8_t cmd,
                                   mcs_play_2_ctxt* ctxt,
                                   mcs_play_2_t* param, int32_t handle_index)
{
    struct mixer *mixer = mcs_info_2[handle_index].mixer;
    struct audio_route *ar = mcs_info_2[handle_index].audio_route;
    struct device_config dev;
    uint32_t dev_kv = 0;
    int32_t ret = AR_EOK;

    if (ctxt == NULL)
        return AR_EBADPARAM;

    switch (cmd) {
    case MCS_START:
        AR_LOG_INFO(LOG_TAG, "MCS Playback 2 start, handle %d", handle_index + 1);
        if (param == NULL || mcs_validate_kv(&param->graph_key_vector, false) ||
            mcs_validate_kv(&param->cal_key_vector, true) ||
            (param->tag_data_size && !param->tag_data))
            return AR_EBADPARAM;
        if (ctxt->cur_state != MCS_STATE_IDLE)
            return AR_EBUSY;
        memcpy(&ctxt->cur_param, param, sizeof(ctxt->cur_param));
        ctxt->cur_param.filename[MCS_MAX_FILENAME_LENGTH - 1] = '\0';

        ret = mcs_play_resolve(&param->graph_key_vector, &param->device_properties,
                               &dev_kv, &dev, ctxt->intf_name, ctxt->snd_device_name);
        if (ret)
            return ret;

        ctxt->device = mcs_fe_acquire(DEVICERX, false);
        if (ctxt->device < 0)
            return AR_ENORESOURCE;

        ret = mcs_play_graph_setup(mixer, ctxt->device, dev_kv, ctxt->intf_name, &dev,
                                   &param->graph_key_vector, &param->cal_key_vector,
                                   param->tag_data, param->tag_data_size);
        if (ret == AR_EOK)
            ret = mcs_play_2_prepare(ctxt, handle_index);
        if (ret == AR_EOK) {
            ctxt->cur_state = MCS_STATE_RUNNING;
            ret = ar_osal_thread_create(&ctxt->tid, &ctxt->tattr,
                                        mcs_play_2_sample, (void *)ctxt);
            if (ret) {
                AR_LOG_ERR(LOG_TAG, "MCS Playback 2 start thread failed");
                ctxt->tid = NULL;
                ctxt->cur_state = MCS_STATE_IDLE;
            }
        }
        if (ret)
            MCS_SESSION_STOP(ctxt, DEVICERX, mixer, ar);
        break;
    case MCS_STOP:
        AR_LOG_INFO(LOG_TAG, "MCS Playback 2 stop, handle %d", handle_index + 1);
        MCS_SESSION_STOP(ctxt, DEVICERX, mixer, ar);
        break;
    default:
        AR_LOG_ERR(LOG_TAG, "cmd not found  %x ", cmd);
        ret = AR_EFAILED;
        break;
    }
    return ret;
}

static int32_t process_record_request(uint8_t cmd,
                                struct mcs_rec_ctxt* ctxt,
                                mcs_record_t *param)
{
    struct mixer *mixer = mcs_info->mixer;
    struct audio_route *ar = mcs_info->audio_route;
    struct device_config dev, strm;
    uint32_t dev_kv = 0;
    int32_t ret = AR_EOK;

    if (ctxt == NULL)
        return AR_EBADPARAM;

    switch (cmd) {
    case MCS_START:
        AR_LOG_INFO(LOG_TAG, "MCS Record start");
        if (param == NULL || mcs_validate_kv(&param->graph_key_vector, false))
            return AR_EBADPARAM;
        if (ctxt->cur_state != MCS_STATE_IDLE) {
            AR_LOG_ERR(LOG_TAG, "record session already active");
            return AR_EBUSY;
        }
        memcpy(&ctxt->cur_param, param, sizeof(ctxt->cur_param));
        ctxt->cur_param.filename[MCS_MAX_FILENAME_LENGTH - 1] = '\0';

        ret = mcs_rec_resolve(&param->graph_key_vector, &param->device_properties,
                              &param->stream_properties, &dev_kv, &dev, &strm,
                              ctxt->intf_name, ctxt->snd_device_name);
        if (ret)
            return ret;
        ctxt->dkv = dev_kv;

        ctxt->device = mcs_fe_acquire(DEVICETX, true);
        if (ctxt->device < 0)
            return AR_ENORESOURCE;

        ret = mcs_rec_graph_setup(mixer, ctxt->device, dev_kv, ctxt->intf_name, &dev, &strm,
                                  &param->graph_key_vector, NULL, NULL, 0);
        if (ret == AR_EOK)
            ret = mcs_record_prepare(ctxt);
        if (ret == AR_EOK) {
            ctxt->cur_state = MCS_STATE_RUNNING;
            ret = ar_osal_thread_create(&ctxt->tid, &ctxt->tattr,
                                        mcs_record_sample, (void *)ctxt);
            if (ret) {
                AR_LOG_ERR(LOG_TAG, "Unable to create thread for record");
                ctxt->tid = NULL;
                ctxt->cur_state = MCS_STATE_IDLE;
            }
        }
        if (ret)
            MCS_SESSION_STOP(ctxt, DEVICETX, mixer, ar);
        break;
    case MCS_STOP:
        AR_LOG_INFO(LOG_TAG, "MCS Record stop");
        if (ctxt->cur_state != MCS_STATE_IDLE || ctxt->device >= 0)
            MCS_SESSION_STOP(ctxt, DEVICETX, mixer, ar);
        break;
    default:
        AR_LOG_ERR(LOG_TAG, "Invalid command");
        ret = AR_EFAILED;
        break;
    }
    return ret;
}

static int32_t process_record_2_request(uint8_t cmd,
                                struct mcs_rec_2_ctxt* ctxt,
                                mcs_record_2_t *param, int32_t handle_index)
{
    struct mixer *mixer = mcs_info_2[handle_index].mixer;
    struct audio_route *ar = mcs_info_2[handle_index].audio_route;
    struct device_config dev, strm;
    uint32_t dev_kv = 0;
    int32_t ret = AR_EOK;

    if (ctxt == NULL)
        return AR_EBADPARAM;

    switch (cmd) {
    case MCS_START:
        AR_LOG_INFO(LOG_TAG, "MCS Record 2 start, handle %d", handle_index + 1);
        if (param == NULL || mcs_validate_kv(&param->graph_key_vector, false) ||
            mcs_validate_kv(&param->cal_key_vector, true) ||
            (param->tag_data_size && !param->tag_data))
            return AR_EBADPARAM;
        if (ctxt->cur_state != MCS_STATE_IDLE)
            return AR_EBUSY;
        memcpy(&ctxt->cur_param, param, sizeof(ctxt->cur_param));
        ctxt->cur_param.filename[MCS_MAX_FILENAME_LENGTH - 1] = '\0';

        ret = mcs_rec_resolve(&param->graph_key_vector, &param->device_properties,
                              &param->stream_properties, &dev_kv, &dev, &strm,
                              ctxt->intf_name, ctxt->snd_device_name);
        if (ret)
            return ret;
        ctxt->dkv = dev_kv;

        ctxt->device = mcs_fe_acquire(DEVICETX, false);
        if (ctxt->device < 0)
            return AR_ENORESOURCE;

        ret = mcs_rec_graph_setup(mixer, ctxt->device, dev_kv, ctxt->intf_name, &dev, &strm,
                                  &param->graph_key_vector, &param->cal_key_vector,
                                  param->tag_data, param->tag_data_size);
        if (ret == AR_EOK)
            ret = mcs_record_2_prepare(ctxt, handle_index);
        if (ret == AR_EOK) {
            ctxt->cur_state = MCS_STATE_RUNNING;
            ret = ar_osal_thread_create(&ctxt->tid, &ctxt->tattr,
                                        mcs_record_2_sample, (void *)ctxt);
            if (ret) {
                AR_LOG_ERR(LOG_TAG, "Unable to create thread for record 2");
                ctxt->tid = NULL;
                ctxt->cur_state = MCS_STATE_IDLE;
            }
        }
        if (ret)
            MCS_SESSION_STOP(ctxt, DEVICETX, mixer, ar);
        break;
    case MCS_STOP:
        AR_LOG_INFO(LOG_TAG, "MCS Record 2 stop, handle %d", handle_index + 1);
        MCS_SESSION_STOP(ctxt, DEVICETX, mixer, ar);
        break;
    default:
        AR_LOG_ERR(LOG_TAG, "Invalid command");
        ret = AR_EFAILED;
        break;
    }
    return ret;
}

static void mcs_release_slot(int32_t index)
{
    ar_osal_mutex_lock(general_lock);
    mcs_info_2[index].handle = 0;
    ar_osal_mutex_unlock(general_lock);
}

/* Start a v2 playback session; returns the client handle in *handle */
static int32_t mcs_start_play_2(mcs_play_2_t *param, uint32_t *handle)
{
    mcs_play_2_ctxt *ctxt;
    int32_t index, ret;

    index = get_available_mcs_info_2_struct_pointer();
    if (index < 0)
        return AR_ENORESOURCE;

    ctxt = calloc(1, sizeof(*ctxt));
    if (ctxt == NULL) {
        mcs_release_slot(index);
        return AR_ENOMEMORY;
    }
    ar_osal_thread_attr_init(&ctxt->tattr);
    ctxt->tid = NULL;
    ctxt->device = -1;
    ctxt->cur_state = MCS_STATE_IDLE;

    ar_osal_mutex_lock(mcs_info_2[index].lock);
    mcs_info_2[index].pb_ctxt = ctxt;
    ret = process_playback_2_request(MCS_START, ctxt, param, index);
    if (ret) {
        mcs_info_2[index].pb_ctxt = NULL;
        free(ctxt);
    }
    ar_osal_mutex_unlock(mcs_info_2[index].lock);

    if (ret) {
        mcs_release_slot(index);
        return ret;
    }
    *handle = (uint32_t)index + 1;
    return AR_EOK;
}

/* Start a v2 record session; returns the client handle in *handle */
static int32_t mcs_start_rec_2(mcs_record_2_t *param, uint32_t *handle)
{
    mcs_rec_2_ctxt *ctxt;
    int32_t index, ret;

    index = get_available_mcs_info_2_struct_pointer();
    if (index < 0)
        return AR_ENORESOURCE;

    ctxt = calloc(1, sizeof(*ctxt));
    if (ctxt == NULL) {
        mcs_release_slot(index);
        return AR_ENOMEMORY;
    }
    ar_osal_thread_attr_init(&ctxt->tattr);
    ctxt->tid = NULL;
    ctxt->device = -1;
    ctxt->cur_state = MCS_STATE_IDLE;

    ar_osal_mutex_lock(mcs_info_2[index].lock);
    mcs_info_2[index].rec_ctxt = ctxt;
    ret = process_record_2_request(MCS_START, ctxt, param, index);
    if (ret) {
        mcs_info_2[index].rec_ctxt = NULL;
        free(ctxt);
    }
    ar_osal_mutex_unlock(mcs_info_2[index].lock);

    if (ret) {
        mcs_release_slot(index);
        return ret;
    }
    *handle = (uint32_t)index + 1;
    return AR_EOK;
}

/* Stop and free whatever runs in mcs_info_2[index] */
static int32_t mcs_stop_session(int32_t index)
{
    int32_t ret = AR_EOK, r;

    ar_osal_mutex_lock(mcs_info_2[index].lock);
    if (mcs_info_2[index].pb_ctxt) {
        r = process_playback_2_request(MCS_STOP, mcs_info_2[index].pb_ctxt, NULL, index);
        if (r && !ret)
            ret = r;
        free(mcs_info_2[index].pb_ctxt);
        mcs_info_2[index].pb_ctxt = NULL;
    }
    if (mcs_info_2[index].rec_ctxt) {
        r = process_record_2_request(MCS_STOP, mcs_info_2[index].rec_ctxt, NULL, index);
        if (r && !ret)
            ret = r;
        free(mcs_info_2[index].rec_ctxt);
        mcs_info_2[index].rec_ctxt = NULL;
    }
    ar_osal_mutex_unlock(mcs_info_2[index].lock);

    mcs_release_slot(index);
    return ret;
}

static int32_t mcs_multi_play_rec(mcs_multi_play_rec_t *req,
                                  mcs_multi_play_rec_handle_list_t *rsp)
{
    uint32_t *started = NULL;
    uint32_t n_started = 0, i, h;
    int32_t ret = AR_EOK;

    if (req->num_sessions == 0 || req->num_sessions > MAX_SESSIONS ||
        req->sessions == NULL || rsp->handles == NULL) {
        AR_LOG_ERR(LOG_TAG, "invalid multi play/rec request, %u sessions",
                   req->num_sessions);
        return AR_EBADPARAM;
    }

    started = calloc(2 * req->num_sessions, sizeof(uint32_t));
    if (started == NULL)
        return AR_ENOMEMORY;

    for (i = 0; i < req->num_sessions; i++) {
        rsp->handles[i].playback_handle = 0;
        rsp->handles[i].record_handle = 0;
    }

    for (i = 0; i < req->num_sessions && ret == AR_EOK; i++) {
        AR_LOG_DEBUG(LOG_TAG, "session num: %u", i);
        if (req->sessions[i].record) {
            ret = mcs_start_rec_2(req->sessions[i].record, &h);
            if (ret)
                break;
            rsp->handles[i].record_handle = h;
            started[n_started++] = h;
        }
        if (req->sessions[i].playback) {
            ret = mcs_start_play_2(req->sessions[i].playback, &h);
            if (ret)
                break;
            rsp->handles[i].playback_handle = h;
            started[n_started++] = h;
        }
    }

    if (ret) {
        AR_LOG_ERR(LOG_TAG, "multi play/rec failed at session %u, ret %d; rolling back",
                   i, ret);
        while (n_started > 0) {
            int32_t index = mcs_handle_to_index(started[--n_started]);
            if (index >= 0)
                mcs_stop_session(index);
        }
        for (i = 0; i < req->num_sessions; i++) {
            rsp->handles[i].playback_handle = 0;
            rsp->handles[i].record_handle = 0;
        }
    }

    free(started);
    return ret;
}

MCS_EXPORT int32_t mcs_stream_cmd(uint32_t cmd, uint8_t *cmd_buf,
                     uint32_t cmd_buf_size, uint8_t *rsp_buf,
                     uint32_t rsp_buf_size, uint32_t *rsp_buf_bytes_filled)
{
    int32_t ret = AR_EOK, r;
    uint32_t j, handle = 0;
    mcs_play_rec_t *pdata;
    mcs_session_handles_t *sh;

    (void)cmd_buf_size;
    (void)rsp_buf_size;
    (void)rsp_buf_bytes_filled;

    AR_LOG_INFO(LOG_TAG, "Enter %x cmd", cmd);

    if (mcs_info == NULL) {
        AR_LOG_ERR(LOG_TAG, "MCS is not initialized");
        return AR_ENOTREADY;
    }

    ar_osal_mutex_lock(mcs_info->lock);

    /*cmd_buf expect to be NULL in MCS_CMD_STOP case*/
    if (cmd_buf == NULL && cmd != MCS_CMD_STOP) {
        AR_LOG_ERR(LOG_TAG, "%s:%d null pointer", __func__, __LINE__);
        ret = AR_EBADPARAM;
        goto unlock_main_lock;
    }

    switch (cmd) {
    case MCS_CMD_PLAY:
        AR_LOG_INFO(LOG_TAG, "MCS_CMD_PLAY");
        ret = process_playback_request(MCS_START, mcs_info->pb_ctxt,
                                       (mcs_play_t *) cmd_buf);
        break;

    case MCS_CMD_REC:
        AR_LOG_INFO(LOG_TAG, "MCS_CMD_REC");
        ret = process_record_request(MCS_START, mcs_info->rec_ctxt,
                                     (mcs_record_t *) cmd_buf);
        break;

    case MCS_CMD_PLAY_REC:
        AR_LOG_INFO(LOG_TAG, "MCS_CMD_PLAY_REC");
        pdata = (mcs_play_rec_t *)cmd_buf;
        ret = process_playback_request(MCS_START, mcs_info->pb_ctxt,
                                       &pdata->playback_session);
        if (ret == AR_EOK) {
            ret = process_record_request(MCS_START, mcs_info->rec_ctxt,
                                         &pdata->record_session);
            if (ret != AR_EOK)
                process_playback_request(MCS_STOP, mcs_info->pb_ctxt, NULL);
        }
        break;

    case MCS_CMD_STOP:
        AR_LOG_INFO(LOG_TAG, "MCS_CMD_STOP");
        ret = process_playback_request(MCS_STOP, mcs_info->pb_ctxt, NULL);
        r = process_record_request(MCS_STOP, mcs_info->rec_ctxt, NULL);
        if (ret == AR_EOK)
            ret = r;
        break;

    case MCS_CMD_PLAY_2:
    case MCS_CMD_REC_2:
        AR_LOG_INFO(LOG_TAG, "%s", cmd == MCS_CMD_PLAY_2 ? "MCS_CMD_PLAY_2" : "MCS_CMD_REC_2");
        sh = (mcs_session_handles_t *)rsp_buf;
        if (sh == NULL || sh->handles == NULL) {
            AR_LOG_ERR(LOG_TAG, "%s:%d null response buffer", __func__, __LINE__);
            ret = AR_EBADPARAM;
            goto unlock_main_lock;
        }
        if (cmd == MCS_CMD_PLAY_2)
            ret = mcs_start_play_2((mcs_play_2_t *)cmd_buf, &handle);
        else
            ret = mcs_start_rec_2((mcs_record_2_t *)cmd_buf, &handle);
        if (ret == AR_EOK) {
            /* PLAY_2 / REC_2 always return exactly one handle */
            sh->handles[0] = handle;
            AR_LOG_INFO(LOG_TAG, "session started, handle %u", handle);
        }
        break;

    case MCS_CMD_MULTI_PLAY_REC:
        AR_LOG_INFO(LOG_TAG, "MCS_CMD_MULTI_PLAY_REC");
        if (rsp_buf == NULL) {
            AR_LOG_ERR(LOG_TAG, "%s:%d null response buffer", __func__, __LINE__);
            ret = AR_EBADPARAM;
            goto unlock_main_lock;
        }
        ret = mcs_multi_play_rec((mcs_multi_play_rec_t *)cmd_buf,
                                 (mcs_multi_play_rec_handle_list_t *)rsp_buf);
        break;

    case MCS_CMD_STOP_2:
        AR_LOG_INFO(LOG_TAG, "MCS_CMD_STOP_2");
        sh = (mcs_session_handles_t *)cmd_buf;
        if (sh->num_handles == 0 || sh->num_handles > MAX_SESSIONS || sh->handles == NULL) {
            AR_LOG_ERR(LOG_TAG, "invalid stop request, %u handles", sh->num_handles);
            ret = AR_EBADPARAM;
            goto unlock_main_lock;
        }
        for (j = 0; j < sh->num_handles; j++) {
            int32_t index = mcs_handle_to_index(sh->handles[j]);

            AR_LOG_INFO(LOG_TAG, "Stop session handle %u", sh->handles[j]);
            if (index < 0) {
                AR_LOG_ERR(LOG_TAG, "invalid or inactive handle %u", sh->handles[j]);
                if (ret == AR_EOK)
                    ret = AR_EBADPARAM;
                continue;
            }
            r = mcs_stop_session(index);
            if (r && ret == AR_EOK)
                ret = r;
        }
        break;

    default:
        AR_LOG_ERR(LOG_TAG, "%s: invalid command ID from ATS: 0x%x\n",
                                                        __func__, cmd);
        ret = AR_EUNSUPPORTED;
        break;
    }

unlock_main_lock:
    ar_osal_mutex_unlock(mcs_info->lock);
    AR_LOG_INFO(LOG_TAG, "Main Exit, return value : %d", ret);
    return ret;
}

MCS_EXPORT int32_t mcs_get_api_version(mcs_version_t *api_version)
{
    if (api_version == NULL)
        return AR_EBADPARAM;
    api_version->major = MCS_API_MAJOR_VERSION_1;
    api_version->minor = MCS_API_MINOR_VERSION_1;
    return AR_EOK;
}

/*
 * Find the codec sound card the same way PAL does: the first card, starting
 * at 0, that is not a USB card. Returns the card number and its name.
 */
static int mcs_find_snd_card(char **card_name)
{
    char usb_path[64];
    struct mixer *tmp_mixer;
    int retry = 0, card;

    *card_name = NULL;
    do {
        for (card = 0; card < MAX_SND_CARD; card++) {
            tmp_mixer = mixer_open(card);
            if (!tmp_mixer)
                continue;

            snprintf(usb_path, sizeof(usb_path), "/proc/asound/card%d/usbid", card);
            if (access(usb_path, F_OK) == 0) {
                AR_LOG_INFO(LOG_TAG, "ignore USB sound card %d", card);
                mixer_close(tmp_mixer);
                continue;
            }
            *card_name = strdup(mixer_get_name(tmp_mixer));
            mixer_close(tmp_mixer);
            if (*card_name == NULL)
                return -ENOMEM;
            AR_LOG_INFO(LOG_TAG, "sound card %d: %s", card, *card_name);
            return card;
        }
        AR_LOG_INFO(LOG_TAG, "No audio mixer, retry %d", retry);
        sleep(1);
    } while (++retry <= MAX_RETRY_CNT);

    return -ENODEV;
}

static void mcs_build_xml_path(char *out, size_t len, const char *dir,
                               const char *base, const char *extn)
{
    if (extn && extn[0])
        snprintf(out, len, "%s/%s%s%s%s", dir, base, XML_FILE_DELIMITER, extn, XML_FILE_EXT);
    else
        snprintf(out, len, "%s/%s%s", dir, base, XML_FILE_EXT);
}

static void mcs_free_contexts(void)
{
    if (!mcs_info)
        return;
    free(mcs_info->rec_ctxt);
    mcs_info->rec_ctxt = NULL;
    free(mcs_info->pb_ctxt);
    mcs_info->pb_ctxt = NULL;
    if (mcs_info->audio_route) {
        audio_route_free(mcs_info->audio_route);
        mcs_info->audio_route = NULL;
    }
    if (mcs_info->mixer) {
        mixer_close(mcs_info->mixer);
        mcs_info->mixer = NULL;
    }
    free_devs_list();
    free(mcs_info);
    mcs_info = NULL;
}

MCS_EXPORT int32_t mcs_init(void)
{
    int ret = 0;
    int snd_card, i;
    char *snd_card_name = NULL;
    char mixer_xml_file[MIXER_PATH_MAX_LENGTH] = {0};
    char vendor_config_path[VENDOR_CONFIG_PATH_MAX_LENGTH] = {0};
    char file_name_extn[XML_PATH_EXTN_MAX_SIZE] = {0};
    char file_name_extn_wo_variant[XML_PATH_EXTN_MAX_SIZE] = {0};

    AR_LOG_INFO(LOG_TAG, "enter");

    if (mcs_info) {
        AR_LOG_INFO(LOG_TAG, "already initialized");
        return 0;
    }

    snd_card = mcs_find_snd_card(&snd_card_name);
    if (snd_card < 0) {
        AR_LOG_ERR(LOG_TAG, "audio mixer open failure");
        return -EINVAL;
    }

    mcs_info = calloc(1, sizeof(struct acdb_mcs));
    if (mcs_info == NULL) {
        ret = AR_ENOMEMORY;
        goto err;
    }
    list_init(&mcs_info->devs_list);

    mcs_info->pb_ctxt = calloc(1, sizeof(struct mcs_play_ctxt));
    mcs_info->rec_ctxt = calloc(1, sizeof(struct mcs_rec_ctxt));
    if (!mcs_info->pb_ctxt || !mcs_info->rec_ctxt) {
        AR_LOG_ERR(LOG_TAG, "%s: memory allocation failed.", __func__);
        ret = AR_ENOMEMORY;
        goto err;
    }
    mcs_info->pb_ctxt->cur_state = MCS_STATE_IDLE;
    mcs_info->pb_ctxt->device = -1;
    mcs_info->pb_ctxt->tid = NULL;
    ar_osal_thread_attr_init(&mcs_info->pb_ctxt->tattr);
    mcs_info->rec_ctxt->cur_state = MCS_STATE_IDLE;
    mcs_info->rec_ctxt->device = -1;
    mcs_info->rec_ctxt->tid = NULL;
    ar_osal_thread_attr_init(&mcs_info->rec_ctxt->tattr);

    is_native_snd_card = true;
    mcs_info->mixer = mixer_open(SND_CARD_VIRTUAL_NATIVE);
    if (!(mcs_info->mixer)) {
        AR_LOG_INFO(LOG_TAG, "Failed to open mixer for native card:%d, retry card:%d",
                    SND_CARD_VIRTUAL_NATIVE, SND_CARD_VIRTUAL);
        mcs_info->mixer = mixer_open(SND_CARD_VIRTUAL);
        if (!(mcs_info->mixer)) {
            AR_LOG_ERR(LOG_TAG, "Failed to open mixer for card:%d", SND_CARD_VIRTUAL);
            ret = -EINVAL;
            goto err;
        }
        is_native_snd_card = false;
    }

    getFileNameExtn(snd_card_name, file_name_extn, file_name_extn_wo_variant);
    getVendorConfigPath(vendor_config_path, sizeof(vendor_config_path));

    /* FE pools: legacy defaults unless mcs_defs xml provides <mcs_fe_ids> */
    pb_fe_pool = default_pb_fe_pool;
    rec_fe_pool = default_rec_fe_pool;

    /* mcs_defs_<card extn>.xml, then the name without the variant */
    mcs_build_xml_path(adev_info_xml_file, sizeof(adev_info_xml_file), vendor_config_path,
                       ADEV_INFO_XMLFILE_BASE_STRING_NAME, file_name_extn);
    if (access(adev_info_xml_file, R_OK) != 0 && file_name_extn_wo_variant[0])
        mcs_build_xml_path(adev_info_xml_file, sizeof(adev_info_xml_file), vendor_config_path,
                           ADEV_INFO_XMLFILE_BASE_STRING_NAME, file_name_extn_wo_variant);

    if (access(adev_info_xml_file, R_OK) == 0) {
        AR_LOG_INFO(LOG_TAG, "mcs xml path : %s", adev_info_xml_file);
        ret = parse_and_update_audio_defs(adev_info_xml_file);
        if (ret != 0) {
            AR_LOG_ERR(LOG_TAG, "mcs xml parsing failed with ret = %d", ret);
            ret = -EINVAL;
            goto err;
        }
    } else {
#ifdef MCS_REQUIRE_DEFS_XML
        AR_LOG_ERR(LOG_TAG, "%s not found; MCS needs it to know its front ends and "
                   "back ends on this target", adev_info_xml_file);
        ret = -ENOENT;
        goto err;
#else
        AR_LOG_INFO(LOG_TAG, "%s not found, using built-in defaults", adev_info_xml_file);
#endif
    }
    AR_LOG_INFO(LOG_TAG, "MCS front ends: playback %u (v1 PCM%u), record %u (v1 PCM%u)",
                pb_fe_pool.count, pb_fe_pool.v1_id, rec_fe_pool.count, rec_fe_pool.v1_id);

    /* <base>_<card extn>.xml, then the name without the variant, per base */
    for (i = 0; !mcs_info->audio_route &&
                i < sizeof(mixer_xml_base_names) / sizeof(mixer_xml_base_names[0]); i++) {
        mcs_build_xml_path(mixer_xml_file, sizeof(mixer_xml_file), vendor_config_path,
                           mixer_xml_base_names[i], file_name_extn);
        if (access(mixer_xml_file, R_OK) == 0)
            mcs_info->audio_route = audio_route_init(snd_card, mixer_xml_file);
        if (mcs_info->audio_route || !file_name_extn_wo_variant[0])
            continue;
        mcs_build_xml_path(mixer_xml_file, sizeof(mixer_xml_file), vendor_config_path,
                           mixer_xml_base_names[i], file_name_extn_wo_variant);
        if (access(mixer_xml_file, R_OK) == 0)
            mcs_info->audio_route = audio_route_init(snd_card, mixer_xml_file);
    }
    if (!mcs_info->audio_route) {
        /* codec-less targets: back ends need no mixer path, keep going */
        AR_LOG_ERR(LOG_TAG, "no mixer_paths xml for %s in %s; mixer paths will not be applied",
                   file_name_extn, vendor_config_path);
    } else {
        AR_LOG_INFO(LOG_TAG, "audio route %p, mixer path %s",
                    mcs_info->audio_route, mixer_xml_file);
    }

    ar_osal_mutex_create(&mcs_info->lock);
    ar_osal_mutex_create(&general_lock);
    ar_osal_mutex_create(&fe_lock);

    /*Initializing all sessions*/
    for (i = 0; i < MAX_SESSIONS; i++) {
        mcs_info_2[i].handle = 0;
        mcs_info_2[i].pb_ctxt = NULL;
        mcs_info_2[i].rec_ctxt = NULL;
        mcs_info_2[i].mixer = mcs_info->mixer;
        mcs_info_2[i].audio_route = mcs_info->audio_route;
        ar_osal_mutex_create(&mcs_info_2[i].lock);
    }

    free(snd_card_name);
    AR_LOG_INFO(LOG_TAG, "exit");
    return 0;

err:
    mcs_free_contexts();
    free(snd_card_name);
    return ret;
}

MCS_EXPORT int32_t ats_mcs_deinit(void)
{
    int i;

    AR_LOG_INFO(LOG_TAG, "Enter");

    if (!mcs_info)
        return AR_EBADPARAM;

    /* Stop every running session before tearing anything down */
    ar_osal_mutex_lock(mcs_info->lock);
    process_playback_request(MCS_STOP, mcs_info->pb_ctxt, NULL);
    process_record_request(MCS_STOP, mcs_info->rec_ctxt, NULL);
    for (i = 0; i < MAX_SESSIONS; i++) {
        if (mcs_info_2[i].handle != 0 || mcs_info_2[i].pb_ctxt || mcs_info_2[i].rec_ctxt)
            mcs_stop_session(i);
    }
    ar_osal_mutex_unlock(mcs_info->lock);

    for (i = 0; i < MAX_SESSIONS; i++) {
        ar_osal_mutex_destroy(mcs_info_2[i].lock);
        mcs_info_2[i].lock = NULL;
        mcs_info_2[i].mixer = NULL;
        mcs_info_2[i].audio_route = NULL;
    }

    ar_osal_mutex_destroy(mcs_info->lock);
    ar_osal_mutex_destroy(general_lock);
    ar_osal_mutex_destroy(fe_lock);
    general_lock = NULL;
    fe_lock = NULL;

    mcs_free_contexts();

    AR_LOG_INFO(LOG_TAG, "Exit");
    return AR_EOK;
}

/* Function to get audio vendor configs path */
static void getVendorConfigPath(char* config_file_path, int path_size)
{
    const char *env = getenv(MCS_CONFIG_PATH_ENV);

    if (env && env[0]) {
        snprintf(config_file_path, path_size, "%s", env);
        return;
    }
#ifdef MCS_HAS_ANDROID_PROPERTIES
    {
        char vendor_sku[PROPERTY_VALUE_MAX] = {'\0'};

        if (property_get("ro.boot.product.vendor.sku", vendor_sku, "") > 0) {
            /* Audio configs are stored in /vendor/etc/audio/sku_${vendor_sku} */
            snprintf(config_file_path, path_size,
                     "%s%s", "/vendor/etc/audio/sku_", vendor_sku);
            return;
        }
    }
#endif
    snprintf(config_file_path, path_size, "%s", MCS_DEFAULT_CONFIG_PATH);
}

static int32_t convert_char_to_hex(char* num)
{
    char *end_ptr = NULL;
    unsigned long long parsed_num;

    if (!num)
        return 0;

    errno = 0;
    parsed_num = strtoull(num, &end_ptr, 0);
    if (errno || end_ptr == num || *end_ptr != '\0')
        return 0;

    return (int32_t)parsed_num;
}

static void remove_spaces_from_string(char* str)
{
    int i = 0, j = 0;

    if (str == NULL)
        return;

    while (str[i] != '\0')
    {
        if (str[i] != ' ' && str[i] != '\n')
            str[j++] = str[i];
        i++;
    }
    str[j] = '\0';
}

static void process_device_data(struct platform_xml_data *data,const XML_Char *tag_name)
{
    struct mcs_dev_def *dev_node = NULL;

    if (!(data && tag_name))
        return;

    if (data->offs <= 0)
        return;
    data->data_buf[data->offs] = '\0';

    if (data->tag == TAG_DEVICE) {
        remove_spaces_from_string(data->data_buf);
        dev_node = node_to_item(list_tail(&mcs_info->devs_list), struct mcs_dev_def, list_node);

        if (dev_node) {
            if (!strcmp(tag_name, "id")) {
                dev_node->key_value = convert_char_to_hex(data->data_buf);
            } else if (!strcmp(tag_name, "back_end_name")) {
                strlcpy(dev_node->back_end_name, data->data_buf, sizeof(dev_node->back_end_name));
            } else if (!strcmp(tag_name, "snd_device_name")) {
                strlcpy(dev_node->snd_device_name, data->data_buf, sizeof(dev_node->snd_device_name));
            }
        }
    }

    return;
}

static void configure_device_list()
{
    struct mcs_dev_def *dev_item = NULL;

    dev_item = calloc(1, sizeof(struct mcs_dev_def));

    if (!dev_item) {
        AR_LOG_ERR(LOG_TAG, "Unable to allocate memory");
        return;
    }

    list_init(&dev_item->usecase_list);

    list_add_tail(&mcs_info->devs_list, &dev_item->list_node);
}

static void configure_usecase_list()
{
    struct mcs_dev_def *dev_node = NULL;
    struct usecase_def *usecase_item = NULL;

    /*fetch the last device node*/
    dev_node = node_to_item(list_tail(&mcs_info->devs_list), struct mcs_dev_def, list_node);
    if (dev_node) {
        usecase_item = calloc(1, sizeof(struct usecase_def));
        if (!usecase_item) {
            AR_LOG_ERR(LOG_TAG, "Unable to allocate memory");
            return;
        }
        list_init(&usecase_item->ckv_list);
        list_add_tail(&dev_node->usecase_list, &usecase_item->list_node);
    }

    return;
}

static void process_usecase_data(struct platform_xml_data *data,const XML_Char *tag_name)
{
    struct mcs_dev_def *dev_node = NULL;
    struct usecase_def *usecase_node = NULL;

    if (!(data && tag_name))
        return;

    if (data->offs <= 0)
        return;

    data->data_buf[data->offs] = '\0';

    if (data->tag == TAG_USECASE) {
        remove_spaces_from_string(data->data_buf);
        /*fetch the last device node*/
        dev_node = node_to_item(list_tail(&mcs_info->devs_list), struct mcs_dev_def, list_node);
        if (dev_node) {
            /*fetch the last usecase node*/
            usecase_node = node_to_item(list_tail(&dev_node->usecase_list), struct usecase_def, list_node);
            if (usecase_node) {
                if (!strcmp(tag_name, "type")) {
                    usecase_node->stream_type =  convert_char_to_hex(data->data_buf);
                }
            }
        }
    }

    return;
}

static void process_cal_data(struct platform_xml_data *data, const XML_Char **attr, const XML_Char *tag_name)
{
    struct mcs_dev_def *dev_node = NULL;
    struct usecase_def *usecase_node = NULL;
    struct mcs_cal_key *ckv_item = NULL, *ckv_node = NULL;
    struct listnode *pv_pair_node = NULL, *temp = NULL;
    const XML_Char *key = NULL;
    const XML_Char *value = NULL;
    int32_t ckv_key = 0;
    int32_t ckv_value = 0;
    int index;
    int i;

    if (!(data && tag_name && attr))
        return;

    if (data->tag == TAG_USECASE) {
        if (!strcmp(tag_name, "ckv")) {
            for (i = 0; attr[i] && attr[i + 1]; i += 2) {
                if (!strcmp(attr[i], "key"))
                    key = attr[i + 1];
                else if (!strcmp(attr[i], "value"))
                    value = attr[i + 1];
            }

            if (!key || !value) {
                AR_LOG_ERR(LOG_TAG,"'key_value' not found");
                goto done;
            }

            ckv_key = convert_char_to_hex((char *)key);
            ckv_value = convert_char_to_hex((char *)value);
            /*fetch the last device node*/
            dev_node = node_to_item(list_tail(&mcs_info->devs_list), struct mcs_dev_def, list_node);
            if (dev_node) {
                /*fetch the last usecase node*/
                usecase_node = node_to_item(list_tail(&dev_node->usecase_list), struct usecase_def, list_node);
                if (usecase_node) {
                    if (list_empty(&usecase_node->ckv_list)) {
                        /*Add the default ckv's to the list*/
                        for (index = 0 ; index < sizeof(default_ckv_list)/sizeof(default_ckv_list[0]) ; index++) {
                            ckv_item = calloc(1, sizeof(struct mcs_cal_key));
                            if (!ckv_item) {
                                AR_LOG_ERR(LOG_TAG, "Unable to allocate memory");
                                return;
                            }
                            ckv_item->ckv.key = default_ckv_list[index].key;
                            ckv_item->ckv.value = default_ckv_list[index].value;
                            list_add_tail(&usecase_node->ckv_list, &ckv_item->list_node);
                        }
                    }

                    /*Add xml ckv only if its not found in default ckv list,
                      else update the value if its not same*/
                    list_for_each_safe(pv_pair_node, temp, &usecase_node->ckv_list) {
                        ckv_node = node_to_item(pv_pair_node, struct mcs_cal_key, list_node);
                        if (ckv_node) {
                            if (ckv_node->ckv.key == ckv_key) {
                                if (ckv_node->ckv.value != ckv_value) {
                                    ckv_node->ckv.value = ckv_value;
                                }
                                goto done;
                            }
                        }
                    }

                    ckv_item = calloc(1, sizeof(struct mcs_cal_key));
                    if (!ckv_item) {
                        AR_LOG_ERR(LOG_TAG, "Unable to allocate memory");
                        return;
                    }
                    ckv_item->ckv.key = ckv_key;
                    ckv_item->ckv.value = ckv_value;
                    list_add_tail(&usecase_node->ckv_list, &ckv_item->list_node);
                }
            }
        }
    }
done:
    return;
}

static void start_tag(void *userdata, const XML_Char *tag_name,
    const XML_Char **attr)
{
    struct platform_xml_data *data = ( struct platform_xml_data *)userdata;

    if (!(data && tag_name && attr)) {
        AR_LOG_ERR(LOG_TAG,"Invalid data or tag name");
        return;
    }

    AR_LOG_DEBUG(LOG_TAG,"start_tag: %s", tag_name);
    if (!strcmp(tag_name, "mcs_defs")) {
        data->tag = TAG_ROOT;
        return;
    } else if (!strcmp(tag_name, "device")) {
        data->tag = TAG_DEVICE;
        configure_device_list();
    } else if (!strcmp(tag_name, "usecase")) {
        data->tag = TAG_USECASE;
        configure_usecase_list();
    } else if (!strcmp(tag_name, "ckv")) {
        process_cal_data(data, attr, tag_name);
    } else if (!strcmp(tag_name, "mcs_fe_ids")) {
        int i;
        for (i = 0; attr[i] && attr[i + 1]; i += 2) {
            struct mcs_fe_pool *pool = NULL;
            if (!strcmp(attr[i], "playback"))
                pool = &pb_fe_pool;
            else if (!strcmp(attr[i], "record"))
                pool = &rec_fe_pool;
            if (!pool) {
                AR_LOG_INFO(LOG_TAG, "unknown mcs_fe_ids attribute %s", attr[i]);
                continue;
            }
            if (mcs_fe_pool_parse(pool, attr[i + 1]))
                AR_LOG_ERR(LOG_TAG, "invalid mcs_fe_ids %s=\"%s\", keeping defaults",
                           attr[i], attr[i + 1]);
        }
    } else if (!strcmp(tag_name, "id") || !strcmp(tag_name, "snd_device_name") ||
               !strcmp(tag_name, "back_end_name") || !strcmp(tag_name, "type")) {
        /* leaf tags: value is consumed from char data in end_tag() */
        return;
    } else {
        AR_LOG_INFO(LOG_TAG, "No matching Tag found: %s", tag_name);
    }
}

static void end_tag(void *userdata, const XML_Char *tag_name)
{
    struct platform_xml_data *data = ( struct platform_xml_data *)userdata;

    if (!(data && tag_name)) {
        AR_LOG_ERR(LOG_TAG,"Invalid data or tag name");
        return;
    }

    AR_LOG_DEBUG(LOG_TAG,"end_tag: %s", tag_name);
    process_device_data(data, tag_name);
    process_usecase_data(data, tag_name);

    /*re-setting the data buf*/
    data->offs = 0;
    data->data_buf[data->offs] = '\0';

    if (!strcmp(tag_name, "usecase")) {
        data->tag = TAG_DEVICE;
        return;
    }
}

static void handle_data(void *userdata, const char *s, int len)
{
    struct platform_xml_data *data = (struct platform_xml_data *)userdata;

    if (!(data && s)) {
        AR_LOG_ERR(LOG_TAG,"Invalid data or string");
        return;
    }

    if (len + data->offs >= sizeof(data->data_buf) ) {
       data->offs += len;
       /* string length overflow, return */
       return;
    } else {
        memcpy(data->data_buf + data->offs, s, len);
        data->offs += len;
    }
}

/* Function to parse xml file */
static void free_devs_list(void)
{
    struct listnode *dev_node, *usecase_node, *ckv_node, *temp, *temp2, *temp3;
    struct mcs_dev_def *dev_item;
    struct usecase_def *usecase_item;
    struct mcs_cal_key *ckv_item;

    if (!mcs_info || list_empty(&mcs_info->devs_list))
        return;

    list_for_each_safe(dev_node, temp, &mcs_info->devs_list) {
        dev_item = node_to_item(dev_node, struct mcs_dev_def, list_node);
        list_for_each_safe(usecase_node, temp2, &dev_item->usecase_list) {
            usecase_item = node_to_item(usecase_node, struct usecase_def, list_node);
            list_for_each_safe(ckv_node, temp3, &usecase_item->ckv_list) {
                ckv_item = node_to_item(ckv_node, struct mcs_cal_key, list_node);
                list_remove(ckv_node);
                free(ckv_item);
            }
            list_remove(usecase_node);
            free(usecase_item);
        }
        list_remove(dev_node);
        free(dev_item);
    }
}

static int parse_and_update_audio_defs(char* adev_info_xml_file)
{
    XML_Parser parser;
    FILE *file = NULL;
    int ret = 0;
    size_t bytes_read;
    void *buf = NULL;
    struct platform_xml_data tag_data;

    memset(&tag_data, 0, sizeof(tag_data));
    AR_LOG_DEBUG(LOG_TAG,"XML parsing started %s", adev_info_xml_file);
    file = fopen(adev_info_xml_file, "r");
    if (!file) {
        AR_LOG_ERR(LOG_TAG,"Failed to open xml %s", adev_info_xml_file);
        return -EINVAL;
    }

    parser = XML_ParserCreate(NULL);
    if (!parser) {
        AR_LOG_ERR(LOG_TAG,"Failed to create XML");
        fclose(file);
        return -EINVAL;
    }

    XML_SetUserData(parser,&tag_data);
    XML_SetElementHandler(parser, start_tag, end_tag);
    XML_SetCharacterDataHandler(parser, handle_data);

    while (1) {
        buf = XML_GetBuffer(parser, 1024);
        if (buf == NULL) {
            AR_LOG_ERR(LOG_TAG,"XML_Getbuffer failed");
            ret = -EINVAL;
            break;
        }

        bytes_read = fread(buf, 1, 1024, file);
        if (bytes_read == 0 && ferror(file)) {
            AR_LOG_ERR(LOG_TAG,"fread failed");
            ret = -EINVAL;
            break;
        }

        if (XML_ParseBuffer(parser, (int)bytes_read, bytes_read == 0) == XML_STATUS_ERROR) {
            AR_LOG_ERR(LOG_TAG,"XML ParseBuffer failed at line %lu: %s",
                       (unsigned long)XML_GetCurrentLineNumber64(parser),
                       XML_ErrorString(XML_GetErrorCode(parser)));
            ret = -EINVAL;
            break;
        }
        if (bytes_read == 0)
            break;
    }

    if (ret != 0)
        free_devs_list();

    XML_ParserFree(parser);
    fclose(file);
    return ret;
}
