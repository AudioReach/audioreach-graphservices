/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 */

/*
 * mcs_test: drive libmcs on the target without ARC/QACT.
 *
 * Issues the same mcs_stream_cmd() calls that ATS makes for the MCS play /
 * record commands, waits for the requested duration (or Ctrl-C) and then
 * sends MCS_CMD_STOP.
 *
 *   mcs_test play <file.wav> [options]
 *   mcs_test rec  <out.wav>  [options]
 *   mcs_test playrec <file.wav> <out.wav> [options]
 *   mcs_test version
 *
 * The graph key vector must match a graph in the ACDB of the target. The
 * defaults are a common speaker playback / speaker mic record graph; use
 * -k / -K (repeatable) to pass the exact keys, e.g. the GKV PAL logs
 * (metadata_print) for the same use case. The CKV comes from the <ckv>
 * entries of the device in mcs_defs_<card>.xml. The device channel count
 * (-C) must match the back end, as PAL logs it in configure_hw_ep_media_config
 * (e.g. 4 for a WSA back end driving two woofers and two tweeters).
 *
 * libmcs opens the AGM virtual sound card in this process. Where AGM runs
 * inside the audio server (PipeWire with PAL), stop the audio server first.
 */

#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <kvh2xml.h>
#include "mcs_api.h"

#define MAX_KVPS 16

/* exported by libmcs for ATS, not declared in mcs_api.h */
extern int32_t ats_mcs_deinit(void);

static volatile sig_atomic_t stop_requested;

static void on_signal(int sig)
{
    (void)sig;
    stop_requested = 1;
}

static void usage(const char *prog)
{
    fprintf(stderr,
        "usage: %s play <file.wav> [options]\n"
        "       %s rec <out.wav> [options]\n"
        "       %s playrec <file.wav> <out.wav> [options]\n"
        "       %s version\n"
        "options:\n"
        "  -d <sec>        duration (default 10)\n"
        "  -r <hz>         sample rate (default 48000)\n"
        "  -c <ch>         stream (file) channels (default 2 play, 2 rec)\n"
        "  -C <ch>         device (back end) channels (default: same as -c),\n"
        "                  e.g. -C 4 for a 4 speaker WSA back end\n"
        "  -b <bits>       bit width 16/24/32 (default 16)\n"
        "  -k <key:value>  playback graph key, hex, repeatable (replaces defaults)\n"
        "  -K <key:value>  record graph key, hex, repeatable (replaces defaults)\n"
        "defaults: play  StreamRX=PCM_LL_PLAYBACK Instance=1 DeviceRX=SPEAKER DevicePP_RX=AUDIO_MBDRC\n"
        "          rec   StreamTX=PCM_RECORD Instance=1 DeviceTX=SPEAKER_MIC DevicePP_TX=AUDIO_FLUENCE_SMECNS\n",
        prog, prog, prog, prog);
}

static int add_kv(mcs_key_value_pair_t *kv, uint32_t *n, const char *arg)
{
    char *end;
    unsigned long k, v;

    if (*n >= MAX_KVPS)
        return -1;
    k = strtoul(arg, &end, 16);
    if (*end != ':')
        return -1;
    v = strtoul(end + 1, &end, 16);
    if (*end != '\0')
        return -1;
    kv[*n].key = (uint32_t)k;
    kv[*n].value = (uint32_t)v;
    (*n)++;
    return 0;
}

static void print_kv(const char *what, const mcs_key_vector_t *kv)
{
    uint32_t i;

    printf("%s GKV:", what);
    for (i = 0; i < kv->num_kvps; i++)
        printf(" 0x%08x:0x%08x", kv->kvp[i].key, kv->kvp[i].value);
    printf("\n");
}

static void set_props(mcs_properties_t *p, uint32_t rate, uint16_t ch, uint16_t bits)
{
    memset(p, 0, sizeof(*p));
    p->sample_rate = rate;
    p->num_channels = ch;
    p->bit_width = bits;
    p->bits_per_sample = bits;
    p->q_factor = bits - 1;
    p->channel_mapping = NULL;
}

static int set_filename(char *dst, int32_t *len, const char *src)
{
    size_t n = strlen(src);

    if (n >= MCS_MAX_FILENAME_LENGTH) {
        fprintf(stderr, "file name too long: %s\n", src);
        return -1;
    }
    memcpy(dst, src, n + 1);
    *len = (int32_t)n;
    return 0;
}

int main(int argc, char **argv)
{
    mcs_key_value_pair_t pkv[MAX_KVPS] = {
        { STREAMRX, PCM_LL_PLAYBACK },
        { INSTANCE, INSTANCE_1 },
        { DEVICERX, SPEAKER },
        { DEVICEPP_RX, DEVICEPP_RX_AUDIO_MBDRC },
    };
    mcs_key_value_pair_t rkv[MAX_KVPS] = {
        { STREAMTX, PCM_RECORD },
        { INSTANCE, INSTANCE_1 },
        { DEVICETX, SPEAKER_MIC },
        { DEVICEPP_TX, DEVICEPP_TX_AUDIO_FLUENCE_SMECNS },
    };
    uint32_t npkv = 4, nrkv = 4;
    int user_pkv = 0, user_rkv = 0;
    int duration = 10, rate = 48000, ch = 0, dev_ch = 0, bits = 16;
    const char *mode, *play_file = NULL, *rec_file = NULL;
    static mcs_play_rec_t req;
    uint32_t cmd, size;
    uint8_t *buf;
    int opt, nargs, i;
    int32_t ret;

    if (argc < 2) {
        usage(argv[0]);
        return 1;
    }
    mode = argv[1];

    if (!strcmp(mode, "version")) {
        mcs_version_t v = { 0 };

        ret = mcs_get_api_version(&v);
        printf("libmcs API version %u.%u (ret %d)\n", v.major, v.minor, ret);
        return ret ? 1 : 0;
    }

    if (!strcmp(mode, "play") || !strcmp(mode, "rec"))
        nargs = 1;
    else if (!strcmp(mode, "playrec"))
        nargs = 2;
    else {
        usage(argv[0]);
        return 1;
    }
    if (argc < 2 + nargs) {
        usage(argv[0]);
        return 1;
    }
    if (!strcmp(mode, "rec"))
        rec_file = argv[2];
    else
        play_file = argv[2];
    if (nargs == 2)
        rec_file = argv[3];

    optind = 2 + nargs;
    while ((opt = getopt(argc, argv, "d:r:c:C:b:k:K:")) != -1) {
        switch (opt) {
        case 'd': duration = atoi(optarg); break;
        case 'r': rate = atoi(optarg); break;
        case 'c': ch = atoi(optarg); break;
        case 'C': dev_ch = atoi(optarg); break;
        case 'b': bits = atoi(optarg); break;
        case 'k':
            if (!user_pkv) { npkv = 0; user_pkv = 1; }
            if (add_kv(pkv, &npkv, optarg)) {
                fprintf(stderr, "bad key:value %s\n", optarg);
                return 1;
            }
            break;
        case 'K':
            if (!user_rkv) { nrkv = 0; user_rkv = 1; }
            if (add_kv(rkv, &nrkv, optarg)) {
                fprintf(stderr, "bad key:value %s\n", optarg);
                return 1;
            }
            break;
        default:
            usage(argv[0]);
            return 1;
        }
    }
    if (duration <= 0 || rate <= 0 || ch < 0 || dev_ch < 0 ||
        (bits != 16 && bits != 24 && bits != 32)) {
        fprintf(stderr, "invalid duration / rate / channels / bit width\n");
        return 1;
    }

    ret = mcs_init();
    if (ret) {
        fprintf(stderr, "mcs_init failed: %d\n", ret);
        return 1;
    }

    if (play_file) {
        mcs_play_t *p = &req.playback_session;
        uint16_t pch = ch ? ch : 2;

        set_props(&p->device_properties, rate, dev_ch ? dev_ch : pch, bits);
        set_props(&p->stream_properties, rate, pch, bits);
        p->graph_key_vector.num_kvps = npkv;
        p->graph_key_vector.kvp = pkv;
        p->playback_mode = MCS_PLAYBACK_REGULAR;
        p->playback_duration_sec = duration;
        if (set_filename(p->filename, &p->filename_len, play_file)) {
            ret = 1;
            goto deinit;
        }
        print_kv("play", &p->graph_key_vector);
        printf("play: stream %u ch, device %u ch, %d hz, %d bit\n",
               p->stream_properties.num_channels,
               p->device_properties.num_channels, rate, bits);
    }
    if (rec_file) {
        mcs_record_t *r = &req.record_session;
        uint16_t rch = ch ? ch : 2;

        set_props(&r->device_properties, rate, dev_ch ? dev_ch : rch, bits);
        set_props(&r->stream_properties, rate, rch, bits);
        r->graph_key_vector.num_kvps = nrkv;
        r->graph_key_vector.kvp = rkv;
        r->record_mode = MCS_RECORD_REGULAR;
        r->write_to_file = 1;
        r->record_duration_sec = duration;
        if (set_filename(r->filename, &r->filename_len, rec_file)) {
            ret = 1;
            goto deinit;
        }
        print_kv("rec", &r->graph_key_vector);
        printf("rec: stream %u ch, device %u ch, %d hz, %d bit\n",
               r->stream_properties.num_channels,
               r->device_properties.num_channels, rate, bits);
    }

    if (play_file && rec_file) {
        cmd = MCS_CMD_PLAY_REC;
        buf = (uint8_t *)&req;
        size = sizeof(req);
    } else if (play_file) {
        cmd = MCS_CMD_PLAY;
        buf = (uint8_t *)&req.playback_session;
        size = sizeof(req.playback_session);
    } else {
        cmd = MCS_CMD_REC;
        buf = (uint8_t *)&req.record_session;
        size = sizeof(req.record_session);
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    ret = mcs_stream_cmd(cmd, buf, size, NULL, 0, NULL);
    if (ret) {
        fprintf(stderr, "%s start failed: %d, see the MCS log\n", mode, ret);
        goto deinit;
    }
    printf("%s started for %d s (Ctrl-C to stop)\n", mode, duration);

    for (i = 0; i < duration * 10 && !stop_requested; i++)
        usleep(100 * 1000);

    ret = mcs_stream_cmd(MCS_CMD_STOP, NULL, 0, NULL, 0, NULL);
    printf("stop: %d\n", ret);
    if (rec_file && !ret)
        printf("recorded to %s\n", rec_file);

deinit:
    ats_mcs_deinit();
    return ret ? 1 : 0;
}
