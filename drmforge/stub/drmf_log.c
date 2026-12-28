#define _GNU_SOURCE
#include "drmf_log.h"
#include "drmf_common.h"

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int g_sink = DRMF_SINK_NONE;
static int g_level = DRMF_LVL_INFO;
static int g_fd = -1;
static char g_project[96] = "";

void drmf_log_init(int sink, const char *path, int level, const char *project) {
    g_sink = sink;
    g_level = level;
    if (project) {
        strncpy(g_project, project, sizeof(g_project) - 1);
        g_project[sizeof(g_project) - 1] = '\0';
    }
    if (sink == DRMF_SINK_STDERR) {
        g_fd = 2;
    } else if (sink == DRMF_SINK_FILE && path && path[0]) {
        g_fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
        if (g_fd < 0) g_sink = DRMF_SINK_NONE;
    } else {
        g_sink = DRMF_SINK_NONE;
    }
}

static double now_ts(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* Copia src en dst escapando comillas/backslash/control para JSON. */
static void json_escape(char *dst, size_t cap, const char *src) {
    size_t j = 0;
    if (!src) src = "";
    for (size_t i = 0; src[i] && j + 2 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            dst[j++] = '\\'; dst[j++] = c;
        } else if (c == '\n') {
            dst[j++] = '\\'; if (j + 1 < cap) dst[j++] = 'n';
        } else if (c < 0x20) {
            /* omitir otros controles */
        } else {
            dst[j++] = c;
        }
    }
    dst[j] = '\0';
}

static void emit(int level, const char *json_body) {
    if (g_sink == DRMF_SINK_NONE || g_fd < 0) return;
    if (level < g_level) return;
    char line[1024];
    char pj[128];
    json_escape(pj, sizeof(pj), g_project);
    int n = snprintf(line, sizeof(line),
        "{\"schema\":%d,\"kind\":\"runtime\",\"ts\":%.3f,\"project\":\"%s\",%s}\n",
        DRMF_LOG_SCHEMA, now_ts(), pj, json_body);
    if (n < 0) return;
    if (n >= (int)sizeof(line)) n = sizeof(line) - 1;
    ssize_t w = write(g_fd, line, (size_t)n);
    (void)w;
}

void drmf_log_runtime(int module, int verdict, int mode, int action,
                      int acted, const char *detail) {
    int level;
    if (verdict == DRMF_DETECTED) level = DRMF_LVL_WARN;
    else if (verdict == DRMF_ERROR) level = DRMF_LVL_ERROR;
    else level = DRMF_LVL_INFO;

    char det[512];
    json_escape(det, sizeof(det), detail);
    char body[900];
    snprintf(body, sizeof(body),
        "\"module\":\"%s\",\"verdict\":\"%s\",\"mode\":\"%s\","
        "\"action\":\"%s\",\"acted\":%s,\"detail\":\"%s\"",
        drmf_module_name(module), drmf_verdict_name(verdict),
        drmf_mode_name(mode), drmf_action_name(action),
        acted ? "true" : "false", det);
    emit(level, body);
}

void drmf_log_info(const char *stage, const char *detail) {
    char st[128], det[512];
    json_escape(st, sizeof(st), stage);
    json_escape(det, sizeof(det), detail);
    char body[800];
    snprintf(body, sizeof(body),
        "\"module\":\"%s\",\"verdict\":\"info\",\"detail\":\"%s\"", st, det);
    emit(DRMF_LVL_INFO, body);
}
