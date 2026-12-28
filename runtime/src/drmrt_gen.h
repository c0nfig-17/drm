/* Configuración por defecto de libdrmrt (usada por el Makefile directo).
 * DRM-Forge regenera este fichero a partir de tu drm.yaml con `drm genlib`. */
#ifndef DRMRT_GEN_H
#define DRMRT_GEN_H
#include "drmf_common.h"

#define DRMRT_PROJECT "drmrt-default"
#define DRMRT_DECOY_EXIT 1

#define DRMRT_LOG_SINK 1   /* 0 none, 1 stderr, 2 file */
#define DRMRT_LOG_PATH ""
#define DRMRT_LOG_LEVEL 1
#define DRMRT_TICK_MS 1000

static const drmf_control_t DRMRT_CONTROLS[] = {
    { DRMF_MOD_TRACERPID_POLL, DRMF_MODE_ENFORCE, DRMF_ACT_EXIT,    1500 },
    { DRMF_MOD_SELF_INTEGRITY, DRMF_MODE_ENFORCE, DRMF_ACT_DELAYED, 0 },
    { DRMF_MOD_BREAKPOINT_SCAN, DRMF_MODE_AUDIT,  DRMF_ACT_DELAYED, 0 },
};
#define DRMRT_CONTROLS_N 3

#endif /* DRMRT_GEN_H */
