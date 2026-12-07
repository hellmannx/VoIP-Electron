#ifndef VOIP_JSON_MINI_H
#define VOIP_JSON_MINI_H

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static inline const char *json_find_key(const char *json, const char *key) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = json;
    while ((p = strstr(p, pat)) != NULL) {
        const char *after = p + strlen(pat);
        while (*after && isspace((unsigned char)*after)) after++;
        if (*after == ':') {
            after++;
            while (*after && isspace((unsigned char)*after)) after++;
            return after;
        }
        p += strlen(pat);
    }
    return NULL;
}

static inline int json_get_str(const char *json, const char *key, char *out, size_t out_sz) {
    const char *v = json_find_key(json, key);
    if (!v || *v != '"') return -1;
    v++;
    size_t i = 0;
    while (*v && *v != '"' && i + 1 < out_sz) {
        if (*v == '\\' && v[1]) {
            v++;
            switch (*v) {
            case 'n': out[i++] = '\n'; break;
            case 'r': out[i++] = '\r'; break;
            case 't': out[i++] = '\t'; break;
            default:  out[i++] = *v; break;
            }
        } else {
            out[i++] = *v;
        }
        v++;
    }
    out[i] = '\0';
    return 0;
}

static inline int json_get_int(const char *json, const char *key, int *out) {
    const char *v = json_find_key(json, key);
    if (!v) return -1;
    if (!isdigit((unsigned char)*v) && *v != '-') return -1;
    *out = atoi(v);
    return 0;
}

static inline int json_get_bool(const char *json, const char *key, int *out) {
    const char *v = json_find_key(json, key);
    if (!v) return -1;
    if (strncmp(v, "true", 4) == 0) { *out = 1; return 0; }
    if (strncmp(v, "false", 5) == 0) { *out = 0; return 0; }
    if (*v == '1') { *out = 1; return 0; }
    if (*v == '0') { *out = 0; return 0; }
    return -1;
}

static inline void json_escape(const char *in, char *out, size_t out_sz) {
    size_t j = 0;
    for (size_t i = 0; in && in[i] && j + 3 < out_sz; ++i) {
        unsigned char c = (unsigned char)in[i];
        if (c == '"' || c == '\\') {
            out[j++] = '\\';
            out[j++] = (char)c;
        } else if (c == '\n') {
            out[j++] = '\\';
            out[j++] = 'n';
        } else if (c == '\r') {
            out[j++] = '\\';
            out[j++] = 'r';
        } else if (c >= 0x20) {
            out[j++] = (char)c;
        }
    }
    out[j] = '\0';
}

#endif /* VOIP_JSON_MINI_H */
