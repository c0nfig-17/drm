#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "win_log.h"

static int g_sink = WSINK_NONE;
static int g_level = WLVL_INFO;
static FILE *g_fp = NULL;
static char g_project[96] = "";

void win_log_init(int sink, const char *path, int level, const char *project) {
    g_sink = sink;
    g_level = level;
    if (project) {
        strncpy(g_project, project, sizeof(g_project) - 1);
        g_project[sizeof(g_project) - 1] = '\0';
    }
    if (sink == WSINK_STDERR) {
        g_fp = stderr;
    } else if (sink == WSINK_FILE && path && path[0]) {
        g_fp = fopen(path, "ab");
        if (!g_fp) g_sink = WSINK_NONE;
    } else if (sink != WSINK_DEBUG) {
        g_sink = WSINK_NONE;
    }
}

static double now_ts(void) {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    unsigned long long t = ((unsigned long long)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    /* 100ns desde 1601-01-01; a segundos unix */
    return (double)(t - 116444736000000000ULL) / 1e7;
}

static void json_escape(char *dst, size_t cap, const char *src) {
    size_t j = 0;
    if (!src) src = "";
    for (size_t i = 0; src[i] && j + 2 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') { dst[j++] = '\\'; dst[j++] = c; }
        else if (c == '\n') { dst[j++] = '\\'; if (j + 1 < cap) dst[j++] = 'n'; }
        else if (c < 0x20) { /* omitir */ }
        else dst[j++] = c;
    }
    dst[j] = '\0';
}

static void emit(int level, const char *json_body) {
    if (g_sink == WSINK_NONE) return;
    if (level < g_level) return;
    char line[1024], pj[128];
    json_escape(pj, sizeof(pj), g_project);
    int n = snprintf(line, sizeof(line),
        "{\"schema\":%d,\"kind\":\"runtime\",\"ts\":%.3f,\"project\":\"%s\",%s}\n",
        DRMF_LOG_SCHEMA, now_ts(), pj, json_body);
    if (n < 0) return;
    if (g_sink == WSINK_DEBUG) {
        OutputDebugStringA(line);
        return;
    }
    if (g_fp) { fwrite(line, 1, (size_t)(n >= (int)sizeof(line) ? (int)sizeof(line) - 1 : n), g_fp); fflush(g_fp); }
}

void win_log_runtime(int module, int verdict, int mode, int action,
                     int acted, const char *detail) {
    int level = (verdict == W_DETECTED) ? WLVL_WARN
              : (verdict == W_ERROR) ? WLVL_ERROR : WLVL_INFO;
    char det[512], body[900];
    json_escape(det, sizeof(det), detail);
    snprintf(body, sizeof(body),
        "\"module\":\"%s\",\"verdict\":\"%s\",\"mode\":\"%s\","
        "\"action\":\"%s\",\"acted\":%s,\"detail\":\"%s\"",
        win_module_name(module), win_verdict_name(verdict),
        win_mode_name(mode), win_action_name(action),
        acted ? "true" : "false", det);
    emit(level, body);
}

void win_log_info(const char *stage, const char *detail) {
    char st[128], det[512], body[800];
    json_escape(st, sizeof(st), stage);
    json_escape(det, sizeof(det), detail);
    snprintf(body, sizeof(body),
        "\"module\":\"%s\",\"verdict\":\"info\",\"detail\":\"%s\"", st, det);
    emit(WLVL_INFO, body);
}
