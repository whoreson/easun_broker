/*
 * easun_monitor.c  -  Easun SMH-III MQTT Monitor
 * C89 port of broker8.py
 *
 * - Minimal MQTT broker (TCP :1883) for the WiFi dongle
 * - Decodes PS4Z / Sgx0 / hIg6 / zsui channel telemetry
 * - Writes HTML on every new dataset
 * - Logs to stdout
 * - Writes changed values to SQLite (Zabbix history table)
 * - Runs in foreground, single process, pthreads for poll loop
 *
 * Build:
 *   gcc -std=c89 -Wall -o easun_monitor easun_monitor.c -lpthread -lsqlite3 -lm
 */

/* Request POSIX extensions needed for pthreads etc., but stay C89 syntactically.
 * 200809L (POSIX.1-2008) is needed for usleep(); everything else was fine at
 * 200112L. Both are well-supported on Linux, FreeBSD, and macOS. */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>
#include <math.h>
#include <errno.h>
#include <ctype.h>

#include <unistd.h>
#include <signal.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <sqlite3.h>

/*
 * Portability: MSG_NOSIGNAL is Linux-specific.
 * Strategy:
 *   1. Block SIGPIPE process-wide at startup (works on every POSIX system).
 *   2. Define MSG_NOSIGNAL to 0 where missing (FreeBSD, macOS, etc.) so the
 *      send() call compiles; the process-level SIG_IGN makes it safe.
 *   3. On accept() we also try SO_NOSIGPIPE (BSD socket option) as a belt-
 *      and-suspenders measure for platforms that support it.
 */
#ifndef MSG_NOSIGNAL
#  define MSG_NOSIGNAL 0
#endif

/* SO_NOSIGPIPE: BSD/macOS only - silently no-op if absent */
#ifndef SO_NOSIGPIPE
#  define SO_NOSIGPIPE_UNAVAILABLE
#endif

/* ================================================================
 * Constants
 * ================================================================ */
#define MQTT_PORT    1883
#define HTML_PATH    "/data/www/default/pv.html"
#define ZABBIX_DB    "/data/db/sqlite/zabbix.db"
#define POLL_INTERVAL 5   /* seconds between i=501 polls */
#define DASHBOARD_INTERVAL 20 /* seconds between terminal dumps */

/* Zabbix item IDs */
#define ITEMID_PV_VOLTAGE       43816
#define ITEMID_PV_POWER         43817
#define ITEMID_GRID_VOLTAGE     43818
#define ITEMID_OUT_POWER        43819
#define ITEMID_BAT_VOLTAGE      44840
#define ITEMID_BAT_CURRENT      44841
#define ITEMID_BAT_SOC          44842
#define ITEMID_INV_TEMP         44843
#define ITEMID_DCDC_TEMP        44844
#define ITEMID_ENERGY_TOTAL     44845

/* ================================================================
 * Logging
 * ================================================================ */
/* Use C99-style __VA_ARGS__ only if compiler supports it, otherwise use direct calls.
   GCC with -std=c89 still accepts __VA_ARGS__ as an extension; suppress the warning
   by wrapping in a function instead. */
static void LOG_INFO (const char *fmt, ...) { va_list a; va_start(a,fmt); printf("?? [INFO]  "); vprintf(fmt,a); putchar('\n'); fflush(stdout); va_end(a); }
static void LOG_WARN (const char *fmt, ...) { va_list a; va_start(a,fmt); printf("?? [WARN]  "); vprintf(fmt,a); putchar('\n'); fflush(stdout); va_end(a); }
static void LOG_DEBUG(const char *fmt, ...) { va_list a; va_start(a,fmt); printf("?? [DEBUG] "); vprintf(fmt,a); putchar('\n'); fflush(stdout); va_end(a); }

/* ================================================================
 * Base64 decoder
 * ================================================================ */
static const signed char B64_TAB[256] = {
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
    52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
    -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
    15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
    -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
    41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
};

/* Returns number of decoded bytes, or -1 on error.
   out must be at least (strlen(in)*3/4+4) bytes. */
static int b64_decode(const char *in, unsigned char *out, int out_max)
{
    int i = 0, o = 0;
    unsigned int buf = 0;
    int bits = 0;
    for (; in[i]; i++) {
        signed char v = B64_TAB[(unsigned char)in[i]];
        if (v < 0) continue;
        buf = (buf << 6) | (unsigned int)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= out_max) return -1;
            out[o++] = (unsigned char)((buf >> bits) & 0xFF);
        }
    }
    return o;
}

/* ================================================================
 * Tiny JSON helpers  (read-only, no allocation)
 * ================================================================
 * We need to extract specific fields from small JSON payloads.
 * No full parser - just targeted search functions.
 */

/* Find a JSON string value for a given key. Returns pointer into src,
   len set to length. Returns NULL if not found. */
static const char *json_str(const char *src, const char *key, int *len)
{
    char needle[64];
    const char *p;
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    p = strstr(src, needle);
    if (!p) return NULL;
    p += strlen(needle);
    while (*p == ' ' || *p == '\t' || *p == ':' || *p == ' ') p++;
    if (*p != '"') return NULL;
    p++;
    *len = 0;
    while (p[*len] && p[*len] != '"') (*len)++;
    return p;
}

/* Copy a JSON string value into buf (NUL terminated). Returns 0 if found. */
static int json_str_copy(const char *src, const char *key, char *buf, int bufsz)
{
    int len = 0;
    const char *v = json_str(src, key, &len);
    if (!v) { buf[0] = '\0'; return -1; }
    if (len >= bufsz) len = bufsz - 1;
    memcpy(buf, v, (size_t)len);
    buf[len] = '\0';
    return 0;
}

/* Get integer value for a key (handles both quoted and unquoted). */
static int json_int(const char *src, const char *key, int def)
{
    char needle[64];
    const char *p;
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    p = strstr(src, needle);
    if (!p) return def;
    p += strlen(needle);
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    if (*p == '"') p++;
    if (*p == '-' || isdigit((unsigned char)*p))
        return (int)strtol(p, NULL, 10);
    return def;
}

/* Locate the start of a JSON array value for a key. */
static const char *json_array_start(const char *src, const char *key)
{
    char needle[64];
    const char *p;
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    p = strstr(src, needle);
    if (!p) return NULL;
    p += strlen(needle);
    while (*p && *p != '[') p++;
    return (*p == '[') ? p : NULL;
}

/* ================================================================
 * Register map types
 * ================================================================ */
typedef struct {
    int    offset;
    const char *name;
    double scale;
    const char *unit;
    int    is_signed;
} RegEntry;

static const RegEntry PS4Z_MAP[] = {
    {  0, "mode",         1.0,   "",    0 },
    {  1, "grid_voltage", 0.1,   "V",   0 },
    {  2, "grid_freq",    0.1,   "Hz",  0 },
    {  3, "pv_voltage",   0.1,   "V",   0 },
    {  4, "pv_power",     1.0,   "W",   0 },
    {  5, "bat_voltage",  0.1,   "V",   0 },
    {  9, "out_voltage",  0.1,   "V",   0 },
    { 10, "out_freq",     0.1,   "Hz",  0 },
    { 11, "out_power",    1.0,   "W",   1 },
    {  6, "bat_x6",       1.0,   "",    0 },
    {  7, "bat_x7",       1.0,   "",    0 },
    {  8, "bat_x8",       1.0,   "",    0 },
    { 12, "bat_current",  0.01,  "A",   1 },
    { 13, "out_current",  0.1,   "A",   0 },
    { 14, "pv_current",   0.1,   "A",   0 },
    { 16, "inv_temp",     0.1,   "C",   1 },
    { 17, "energy_total", 0.001, "kWh", 0 },
    { 18, "bat_soc",      1.0,   "%",   0 },
    { 20, "dcdc_temp",    0.01,  "C",   1 },
};
#define PS4Z_MAP_LEN ((int)(sizeof(PS4Z_MAP)/sizeof(PS4Z_MAP[0])))

static const RegEntry SGXO_MAP[] = {
    {  0, "cfg_byte0",       1.0,  "",   0 },
    {  1, "cfg_byte1",       1.0,  "",   0 },
    {  5, "cfg_bat_low_v",   0.1,  "V",  0 },
    {  6, "cfg_bat_full_v",  1.0,  "V",  0 },
    {  9, "cfg_chg_v1",      0.1,  "V",  0 },
    { 10, "cfg_chg_v2",      0.1,  "V",  0 },
    { 12, "cfg_bat_cap",     1.0,  "Ah", 0 },
    { 13, "cfg_chg_a",       0.1,  "A",  0 },
    { 17, "cfg_bat_cut_v",   0.1,  "V",  0 },
    { 21, "cfg_misc1",       1.0,  "",   0 },
    { 24, "cfg_misc2",       1.0,  "",   0 },
};
#define SGXO_MAP_LEN ((int)(sizeof(SGXO_MAP)/sizeof(SGXO_MAP[0])))

/* ================================================================
 * Register value store
 * ================================================================ */
#define MAX_REGS 64

typedef struct {
    char   name[32];
    double value;
    char   unit[8];
    int    raw;
    int    valid;
} RegVal;

static RegVal g_regs[MAX_REGS];
static int    g_nregs = 0;

static RegVal *reg_find(const char *name)
{
    int i;
    for (i = 0; i < g_nregs; i++)
        if (strcmp(g_regs[i].name, name) == 0) return &g_regs[i];
    return NULL;
}

static RegVal *reg_get_or_create(const char *name)
{
    RegVal *r = reg_find(name);
    if (r) return r;
    if (g_nregs >= MAX_REGS) return NULL;
    r = &g_regs[g_nregs++];
    memset(r, 0, sizeof(*r));
    strncpy(r->name, name, sizeof(r->name)-1);
    return r;
}

static void reg_set(const char *name, double value, const char *unit, int raw)
{
    RegVal *r = reg_get_or_create(name);
    if (!r) return;
    r->value = value;
    strncpy(r->unit, unit, sizeof(r->unit)-1);
    r->raw   = raw;
    r->valid = 1;
}

static const char *mode_name(int m)
{
    switch (m) {
        case 0: return "Power On";
        case 1: return "Standby";
        case 2: return "Mains (Grid)";
        case 3: return "Off-Grid";
        case 4: return "Bypass";
        case 5: return "Charging";
        case 6: return "Fault";
        default: return "Unknown";
    }
}

/* ================================================================
 * SOC estimation (LiFePO4: voltage curve + coulomb counting)
 * ================================================================ */
#define SOC_STATE_FILE  "/tmp/easun_soc.state"
#define BAT_CAPACITY_AH 100
#define BAT_REST_THRESHOLD 1.0

static double g_soc = -1.0;    /* -1 = unseeded */
static time_t g_soc_last_time = 0;

/* Piecewise-linear OCV-to-SOC lookup. 25.6V = 100% (empirical rest OCV). */
static int soc_from_voltage(double ocv)
{
    if (ocv >= 25.6) return 100;
    if (ocv <= 24.0) return 0;
    /* Points: (25.6,100) (25.2,60) (24.8,30) (24.4,10) (24.0,0) */
    const double vpts[] = { 25.6, 25.2, 24.8, 24.4, 24.0 };
    const int    sp[]   = { 100,   60,   30,   10,    0   };
    int i;
    for (i = 0; i < 4; i++) {
        if (ocv >= vpts[i+1]) {
            double frac = (ocv - vpts[i+1]) / (vpts[i] - vpts[i+1]);
            return sp[i+1] + (int)(frac * (sp[i] - sp[i+1]));
        }
    }
    return 0;
}

/* Load persisted SOC from file */
static void soc_load_state(void)
{
    FILE *f = fopen(SOC_STATE_FILE, "r");
    if (f) {
        double soc; time_t ts;
        if (fscanf(f, "%lf %ld", &soc, (long *)&ts) == 2) {
            g_soc = soc;
            g_soc_last_time = ts;
        }
        fclose(f);
    }
}

/* Save SOC to file */
static void soc_save_state(void)
{
    FILE *f = fopen(SOC_STATE_FILE, "w");
    if (f) {
        fprintf(f, "%.1f %ld\n", g_soc, (long)g_soc_last_time);
        fclose(f);
    }
}

/* Update SOC estimate. bat_a is signed: positive=charging, negative=discharging.
   Returns SOC % or -1 if update not possible. */
static double soc_update(double bat_v, double bat_a, int mode)
{
    double ocv;
    int v_pct;
    double coulomb_soc;
    time_t now = time(NULL);
    int dt = (int)(now - g_soc_last_time);
    if (dt < 0) dt = 0;

    /* Estimate OCV from measured voltage */
    if (bat_a < 0) bat_a = -bat_a; /* abs for resistance calc */
    if (bat_a < BAT_REST_THRESHOLD) {
        ocv = bat_v;
    } else {
        /* Charging or discharging correction */
        ocv = bat_v + 0.05 + bat_a * 0.05;
        if (ocv > 25.6) ocv = 25.6;
        if (ocv < 23.0) ocv = 23.0;
    }

    v_pct = soc_from_voltage(ocv);

    /* Coulomb counting */
    if (g_soc < 0) {
        /* Unseeded: use voltage estimate */
        g_soc = (double)v_pct;
        g_soc_last_time = now;
        soc_save_state();
        return g_soc;
    }

    /* Determine current direction from mode */
    if (mode == 3 || mode == 7) {
        bat_a = -bat_a; /* discharging */
    }
    /* mode 4/5 = charging, bat_a stays positive */

    double ah_change = bat_a * dt / 3600.0;
    double soc_change = ah_change / BAT_CAPACITY_AH * 100.0;
    coulomb_soc = g_soc + soc_change;
    if (coulomb_soc < 0) coulomb_soc = 0;
    if (coulomb_soc > 100) coulomb_soc = 100;

    /* Blend: 70% coulomb + 30% voltage */
    g_soc = 0.7 * coulomb_soc + 0.3 * v_pct;
    g_soc_last_time = now;
    soc_save_state();
    return g_soc;
}

/* ================================================================
 * Shared inverter state
 * ================================================================ */
typedef struct {
    char device_id[64];
    char model[64];
    char firmware[32];
    char mac[32];
    char dtu_model[64];
    char dtu_firmware[32];
    int  wifi_signal;
    char ip[40];
    time_t last_seen;
    time_t last_data;
    int  connected;
} InverterState;

static InverterState g_state;
static pthread_mutex_t g_state_lock = PTHREAD_MUTEX_INITIALIZER;

/* Active dongle socket (for poll thread) */
static int g_active_fd = -1;
static pthread_mutex_t g_conn_lock = PTHREAD_MUTEX_INITIALIZER;

/* ================================================================
 * Channel decoder
 * ================================================================ */
static void decode_channel(const char *b64, const RegEntry *map, int mlen)
{
    unsigned char raw[256];
    int rlen, byte_count, n_regs, i;
    unsigned short words[64];

    rlen = b64_decode(b64, raw, (int)sizeof(raw));
    if (rlen < 5) { LOG_WARN("channel too short after b64 (%d bytes)", rlen); return; }

    byte_count = raw[2];
    if (3 + byte_count > rlen) {
        LOG_WARN("channel truncated: need %d data bytes, have %d", byte_count, rlen-3);
        return;
    }

    n_regs = byte_count / 2;
    if (n_regs > 64) n_regs = 64;
    for (i = 0; i < n_regs; i++) {
        int base = 3 + i*2;
        words[i] = (unsigned short)(raw[base] | (raw[base+1] << 8)); /* little-endian */
    }

    for (i = 0; i < mlen; i++) {
        int off = map[i].offset;
        int raw_val;
        double value;
        if (off >= n_regs) continue;
        raw_val = (int)words[off];
        if (map[i].is_signed && raw_val >= 0x8000) raw_val -= 0x10000;
        value = (map[i].scale == 1.0) ? (double)raw_val : raw_val * map[i].scale;
        value = round(value * 1000.0) / 1000.0;
        reg_set(map[i].name, value, map[i].unit, raw_val);
    }
}

/* ================================================================
 * MQTT primitives
 * ================================================================ */
static int recv_exactly(int fd, unsigned char *buf, int n)
{
    int got = 0;
    while (got < n) {
        int r = (int)recv(fd, buf+got, (size_t)(n-got), 0);
        if (r <= 0) return -1;
        got += r;
    }
    return 0;
}

static int decode_remaining_length(int fd, int *out)
{
    int mult = 1, val = 0, i;
    for (i = 0; i < 4; i++) {
        unsigned char b;
        if (recv_exactly(fd, &b, 1) < 0) return -1;
        val += (b & 127) * mult;
        if (!(b & 128)) { *out = val; return 0; }
        mult *= 128;
    }
    return -1;
}

static void encode_remaining_length(int n, unsigned char *out, int *outlen)
{
    *outlen = 0;
    do {
        unsigned char byte = (unsigned char)(n & 0x7F);
        n >>= 7;
        if (n) byte |= 0x80;
        out[(*outlen)++] = byte;
    } while (n);
}

static void mqtt_send(int fd, const unsigned char *data, int len)
{
    int sent = 0;
    while (sent < len) {
        int r = (int)send(fd, data+sent, (size_t)(len-sent), MSG_NOSIGNAL);
        if (r <= 0) return;
        sent += r;
    }
}

static void mqtt_connack(int fd)
{
    unsigned char pkt[] = {0x20, 0x02, 0x00, 0x00};
    mqtt_send(fd, pkt, 4);
}

static void mqtt_suback(int fd, int packet_id, int n_topics)
{
    unsigned char pkt[8];
    int i;
    pkt[0] = 0x90;
    pkt[1] = (unsigned char)(2 + n_topics);
    pkt[2] = (unsigned char)(packet_id >> 8);
    pkt[3] = (unsigned char)(packet_id & 0xFF);
    for (i = 0; i < n_topics && i < 2; i++) pkt[4+i] = 0x00;
    mqtt_send(fd, pkt, 4+n_topics);
}

static void mqtt_pingresp(int fd)
{
    unsigned char pkt[] = {0xD0, 0x00};
    mqtt_send(fd, pkt, 2);
}

static void mqtt_publish(int fd, const char *topic, const char *payload)
{
    unsigned char buf[4096];
    unsigned char rl[4];
    int rl_len, tlen, plen, body_len, pos;

    tlen = (int)strlen(topic);
    plen = (int)strlen(payload);
    /* body = 2 (topic_len) + topic + 1 (0x00 separator) + payload */
    body_len = 2 + tlen + 1 + plen;

    encode_remaining_length(body_len, rl, &rl_len);

    pos = 0;
    buf[pos++] = 0x30;
    memcpy(buf+pos, rl, (size_t)rl_len); pos += rl_len;
    buf[pos++] = (unsigned char)(tlen >> 8);
    buf[pos++] = (unsigned char)(tlen & 0xFF);
    memcpy(buf+pos, topic, (size_t)tlen); pos += tlen;
    buf[pos++] = 0x00;
    memcpy(buf+pos, payload, (size_t)plen); pos += plen;

    mqtt_send(fd, buf, pos);
}

/* ================================================================
 * Token generator  (8 alphanumeric chars, not crypto)
 * ================================================================ */
static void random_token(char *out, int n)
{
    static const char CHARS[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    int i;
    for (i = 0; i < n; i++)
        out[i] = CHARS[rand() % (int)(sizeof(CHARS)-1)];
    out[n] = '\0';
}

/* ================================================================
 * i=501 get-all-channels
 * ================================================================ */
static void send_get_all_channels(int fd, const char *device_id)
{
    char tok[16], sess[16], topic[128], payload[256];
    random_token(tok, 8);
    random_token(sess, 9);
    snprintf(topic, sizeof(topic), "dtu/%s/sub/service/dev_rpc", device_id);
    snprintf(payload, sizeof(payload),
        "{\"c\":5,\"t\":\"%s\",\"s\":\"%s\",\"i\":501,\"b\":{}}",
        tok, sess);
    mqtt_publish(fd, topic, payload);
    LOG_DEBUG("  > sent i=501 get_all_channels to %s", device_id);
}

/* ================================================================
 * Zabbix SQLite writer
 * ================================================================ */
static void zabbix_insert(void)
{
    sqlite3 *db;
    int rc;
    time_t clock_now = time(NULL);

    typedef struct { const char *name; int itemid; int is_float; } ZItem;
    static const ZItem ZITEMS[] = {
        { "pv_voltage",     ITEMID_PV_VOLTAGE,    1 },
        { "pv_power",       ITEMID_PV_POWER,      0 },
        { "grid_voltage",   ITEMID_GRID_VOLTAGE,  1 },
        { "out_power",      ITEMID_OUT_POWER,     0 },
        { "bat_voltage",    ITEMID_BAT_VOLTAGE,   1 },
        { "bat_current",    ITEMID_BAT_CURRENT,   1 },
        { "bat_soc",        ITEMID_BAT_SOC,       0 },
        { "inv_temp",       ITEMID_INV_TEMP,      1 },
        { "dcdc_temp",      ITEMID_DCDC_TEMP,     1 },
        { "energy_total",   ITEMID_ENERGY_TOTAL,  1 },
    };
    #define ZITEMS_LEN ((int)(sizeof(ZITEMS)/sizeof(ZITEMS[0])))
    int i, inserted = 0;

    rc = sqlite3_open(ZABBIX_DB, &db);
    if (rc != SQLITE_OK) {
        LOG_WARN("zabbix db open failed: %s", sqlite3_errmsg(db));
        sqlite3_close(db);
        return;
    }

    for (i = 0; i < ZITEMS_LEN; i++) {
        RegVal *r = reg_find(ZITEMS[i].name);
        double value;
        sqlite3_stmt *qstmt, *istmt;
        double last_val;
        int changed = 1;

        if (!r || !r->valid) continue;
        value = ZITEMS[i].is_float ? r->value : (double)(int)r->value;

        /* Check last stored value */
        rc = sqlite3_prepare_v2(db,
            "SELECT value FROM history WHERE itemid=? ORDER BY clock DESC LIMIT 1",
            -1, &qstmt, NULL);
        if (rc == SQLITE_OK) {
            sqlite3_bind_int(qstmt, 1, ZITEMS[i].itemid);
            if (sqlite3_step(qstmt) == SQLITE_ROW) {
                last_val = sqlite3_column_double(qstmt, 0);
                if (last_val == value) changed = 0;
            }
            sqlite3_finalize(qstmt);
        }

        if (!changed) continue;

        rc = sqlite3_prepare_v2(db,
            "INSERT INTO history (itemid, clock, value) VALUES (?,?,?)",
            -1, &istmt, NULL);
        if (rc == SQLITE_OK) {
            sqlite3_bind_int(istmt, 1, ZITEMS[i].itemid);
            sqlite3_bind_int(istmt, 2, (int)clock_now);
            sqlite3_bind_double(istmt, 3, value);
            sqlite3_step(istmt);
            sqlite3_finalize(istmt);
            inserted++;
        }
    }

    if (inserted)
        LOG_INFO("  + zabbix: inserted %d/%d rows at clock=%ld",
            inserted, ZITEMS_LEN, (long)clock_now);

    sqlite3_close(db);
}

/* ================================================================
 * HTML dashboard writer
 * ================================================================
 * Rewrites HTML from scratch on every data update.
 */
static void write_html(void)
{
    FILE *f;
    time_t now;
    char timebuf[32], last_data_buf[32];
    int mode_v;
    RegVal *r;

    pthread_mutex_lock(&g_state_lock);

    now = time(NULL);
    strftime(timebuf, sizeof(timebuf), "%H:%M:%S", localtime(&now));
    if (g_state.last_data)
        strftime(last_data_buf, sizeof(last_data_buf), "%H:%M:%S",
                 localtime(&g_state.last_data));
    else
        strcpy(last_data_buf, "never");

    f = fopen(HTML_PATH, "w");
    if (!f) {
        pthread_mutex_unlock(&g_state_lock);
        LOG_WARN("cannot open %s for writing: %s", HTML_PATH, strerror(errno));
        return;
    }

/* ---- HTML head + style ---- */
fprintf(f, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
    "<meta charset=\"utf-8\">\n"
    "<meta http-equiv=\"refresh\" content=\"10\">\n"
    "<title>Easun Monitor</title>\n"
    "<style>\n"
    ":root{--bg:#f1f5f9;--card:#fff;--border:#e2e8f0;--text:#1e293b;"
    "--meta:#64748b;--h1:#0284c7;--sec:#0369a1;--secline:#cbd5e1;"
    "--grbg:#dcfce7;--grfg:#15803d;--yebg:#fef9c3;--yefg:#a16207;"
    "--rebg:#fee2e2;--refg:#b91c1c;--grbg2:#f1f5f9;--grfg2:#64748b;"
    "--pv:#d97706;--bat:#059669;--grid:#2563eb;--load:#db2777;}\n"
    "body{font-family:'Segoe UI',sans-serif;background:var(--bg);"
    "color:var(--text);padding:20px;margin:0;}\n"
    "h1{color:var(--h1);font-size:1.4rem;margin:0 0 4px;}\n"
    ".meta{color:var(--meta);font-size:.8rem;margin-bottom:20px;}\n"
    ".grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:12px;}\n"
    ".card{background:var(--card);border-radius:10px;padding:16px;"
    "border:1px solid var(--border);}\n"
    ".ct{font-size:.68rem;text-transform:uppercase;color:var(--meta);"
    "letter-spacing:.05em;margin-bottom:6px;}\n"
    ".cv{font-size:1.55rem;font-weight:700;}\n"
    ".cu{font-size:.8rem;color:var(--meta);margin-left:3px;}\n"
    ".sec{color:var(--sec);font-size:.85rem;text-transform:uppercase;"
    "letter-spacing:.08em;margin:22px 0 10px;"
    "border-bottom:1px solid var(--secline);padding-bottom:4px;}\n"
    ".badge{display:inline-block;padding:2px 10px;border-radius:999px;"
    "font-size:.72rem;font-weight:600;}\n"
    ".bg{background:var(--grbg);color:var(--grfg);}\n"
    ".by{background:var(--yebg);color:var(--yefg);}\n"
    ".br{background:var(--rebg);color:var(--refg);}\n"
    ".bgr{background:var(--grbg2);color:var(--grfg2);"
    "border:1px solid var(--border);}\n"
    ".pv{color:var(--pv);}.bat{color:var(--bat);}"
    ".grid-c{color:var(--grid);}.load{color:var(--load);}\n"
    ".soc-yellow{background:#fef9c3;border-color:#fde047;}\n"
    ".soc-green{background:#dcfce7;border-color:#4ade80;}\n"
    ".soc-red{background:#fee2e2;border-color:#f87171;}\n"
    ".soc-orange{background:#ffedd5;border-color:#fb923c;}\n"
    "</style>\n</head>\n<body>\n");

/* ---- header ---- */
fprintf(f, "<h1>&#9889; Easun SMH-III Monitor</h1>\n<div class=\"meta\">\n");
if (g_state.connected)
    fprintf(f, "<span class=\"badge bg\">Connected</span>");
else
    fprintf(f, "<span class=\"badge br\">Disconnected</span>");
fprintf(f, " &nbsp; Inverter: %s (fw:%s)"
    " &nbsp;|&nbsp; DTU: %s (fw:%s)"
    " &nbsp;|&nbsp; WiFi: %d%%"
    " &nbsp;|&nbsp; IP: %s"
    " &nbsp;|&nbsp; Auto-refresh 10s"
    " &nbsp;|&nbsp; Last data: %s\n</div>\n",
    g_state.model[0]       ? g_state.model       : "?",
    g_state.firmware[0]    ? g_state.firmware     : "?",
    g_state.dtu_model[0]   ? g_state.dtu_model    : "?",
    g_state.dtu_firmware[0]? g_state.dtu_firmware : "?",
    g_state.wifi_signal,
    g_state.ip[0]          ? g_state.ip           : "?",
    last_data_buf);

/* Helper macro - write a value card */
#define CARD(title, regname, colorclass) do { \
    RegVal *_r = reg_find(regname); \
    fprintf(f, "<div class=\"card\"><div class=\"ct\">%s</div>" \
               "<div class=\"cv %s\">", (title), (colorclass)); \
    if (_r && _r->valid) { \
        if (_r->value == (double)(int)_r->value) \
            fprintf(f, "%d", (int)_r->value); \
        else \
            fprintf(f, "%.2f", _r->value); \
        fprintf(f, "<span class=\"cu\">%s</span>", _r->unit); \
    } else fprintf(f, "-"); \
    fprintf(f, "</div></div>\n"); \
} while(0)

/* ---- System ---- */
r = reg_find("mode");
mode_v = (r && r->valid) ? (int)r->value : -1;
fprintf(f, "<div class=\"sec\">System</div>\n<div class=\"grid\">\n");
fprintf(f, "<div class=\"card\"><div class=\"ct\">Operating Mode</div>"
    "<div class=\"cv\"><span class=\"badge %s\">%s</span></div></div>\n",
    (mode_v==2||mode_v==5)?"bg":(mode_v==6)?"br":(mode_v>=3)?"by":"bgr",
    mode_name(mode_v));
{ /* SOC card with color indicator */
    RegVal *soc_r = reg_find("bat_soc_calc");
    RegVal *ba_r = reg_find("bat_current");
    int soc_v = (soc_r && soc_r->valid) ? (int)soc_r->value : -1;
    double ba_v = (ba_r && ba_r->valid) ? ba_r->value : 0;
    const char *soc_cls = "";
    if (soc_v >= 0 && ba_v > 2.0) soc_cls = "soc-yellow";
    else if (soc_v >= 80) soc_cls = "soc-green";
    else if (soc_v < 40) soc_cls = "soc-red";
    else if (ba_v < -2.0) soc_cls = "soc-orange";
    fprintf(f, "<div class=\"card %s\"><div class=\"ct\">Battery SOC</div>"
        "<div class=\"cv bat\">", soc_cls);
    if (soc_v >= 0) fprintf(f, "%d<span class=\"cu\">%%</span>", soc_v);
    else fprintf(f, "-");
    fprintf(f, "</div></div>\n");
}
CARD("Inverter Temp",   "inv_temp",     "");
CARD("DCDC Temp",       "dcdc_temp",    "");
CARD("Lifetime Energy", "energy_total", "");
fprintf(f, "</div>\n");

/* ---- Solar PV ---- */
fprintf(f, "<div class=\"sec\">Solar PV</div>\n<div class=\"grid\">\n");
CARD("PV Voltage", "pv_voltage", "pv");
CARD("PV Current", "pv_current", "pv");
CARD("PV Power",   "pv_power",   "pv");
fprintf(f, "</div>\n");

/* ---- Battery ---- */
fprintf(f, "<div class=\"sec\">Battery</div>\n<div class=\"grid\">\n");
CARD("Voltage",         "bat_voltage", "bat");
CARD("Current",         "bat_current", "bat");
CARD("State of Charge", "bat_soc",     "bat");
fprintf(f, "</div>\n");

/* ---- Grid ---- */
fprintf(f, "<div class=\"sec\">Grid</div>\n<div class=\"grid\">\n");
CARD("Voltage",   "grid_voltage", "grid-c");
CARD("Frequency", "grid_freq",    "grid-c");
fprintf(f, "</div>\n");

/* ---- Output / Load ---- */
fprintf(f, "<div class=\"sec\">Output / Load</div>\n<div class=\"grid\">\n");
CARD("Voltage",       "out_voltage", "load");
CARD("Current",       "out_current", "load");
CARD("Frequency",     "out_freq",    "load");
CARD("Active Power",  "out_power",   "load");
CARD("Load %%",        "load_pct",    "load");
fprintf(f, "</div>\n");

#undef CARD

/* ---- stale dimming script ---- */
fprintf(f, "<script>\n"
    "if(Date.now()-%.0f>60000){\n"
    "document.querySelectorAll('.cv').forEach(e=>e.style.opacity='0.35');}\n"
    "</script>\n",
    g_state.last_data ? (double)g_state.last_data * 1000.0 : 0.0);

fprintf(f, "</body>\n</html>\n");
fclose(f);
pthread_mutex_unlock(&g_state_lock);
LOG_DEBUG("  HTML written to %s", HTML_PATH);
}

/* ================================================================
 * Process ct[] array from i=502
 * ================================================================
 * We scan through the JSON array ourselves: find each {"cn":"...","co":"..."}
 * object and dispatch by channel name.
 */
static void process_channel_array(const char *ct_json)
{
    const char *p = ct_json;
    int new_data = 0;

    while (*p) {
        /* Scan for next { */
        while (*p && *p != '{') p++;
        if (!*p) break;

        {
            /* Find end of this object */
            const char *obj_start = p;
            const char *obj_end;
            char cn[16], co[512];
            int depth = 0;
            const char *q = p;

            /* Find matching } */
            while (*q) {
                if (*q == '{') depth++;
                else if (*q == '}') { depth--; if (!depth) { q++; break; } }
                q++;
            }
            obj_end = q;

            {
                /* Copy out just this object for parsing */
                char obj[600];
                int olen = (int)(obj_end - obj_start);
                if (olen >= (int)sizeof(obj)) olen = (int)sizeof(obj)-1;
                memcpy(obj, obj_start, (size_t)olen);
                obj[olen] = '\0';

                if (json_str_copy(obj, "cn", cn, sizeof(cn)) == 0 &&
                    json_str_copy(obj, "co", co, sizeof(co)) == 0 && co[0])
                {
                    if (strcmp(cn, "PS4Z") == 0) {
                        RegVal *r;
                        double out_power, rated;
                        decode_channel(co, PS4Z_MAP, PS4Z_MAP_LEN);
                        /* Compute load_pct from out_power / rated_power */
                        r = reg_find("out_power");
                        out_power = (r && r->valid) ? r->value : 0.0;
                        r = reg_find("rated_power");
                        rated = (r && r->valid) ? r->value : 3600.0;
                        if (rated > 0.0)
                            reg_set("load_pct", round(out_power/rated*100.0*10.0)/10.0, "%", (int)out_power);
                        /* SOC estimation */
                        {
                            RegVal *rv = reg_find("bat_voltage");
                            RegVal *ra = reg_find("bat_current");
                            RegVal *rm = reg_find("mode");
                            double bv = rv && rv->valid ? rv->value : 0.0;
                            double ba = ra && ra->valid ? ra->value : 0.0;
                            int mode = rm && rm->valid ? (int)rm->value : 0;
                            if (bv > 10.0 && ba != 0.0) {
                                double soc = soc_update(bv, ba, mode);
                                if (soc >= 0.0)
                                    reg_set("bat_soc_calc", round(soc), "%", (int)soc);
                            }
                        }
                        new_data = 1;
                        LOG_INFO("  + PS4Z decoded");

                    } else if (strcmp(cn, "Sgx0") == 0) {
                        decode_channel(co, SGXO_MAP, SGXO_MAP_LEN);
                        LOG_DEBUG("  + Sgx0 decoded");

                    } else if (strcmp(cn, "hIg6") == 0) {
                        unsigned char raw[128];
                        int rlen = b64_decode(co, raw, (int)sizeof(raw));
                        if (rlen >= 7) {
                            int bc = raw[2];
                            if (rlen >= 3+bc && bc >= 6) {
                                /* word[0] = rated bat cap Wh, word[2] = rated bat voltage *0.1 */
                                unsigned short w0 = (unsigned short)(raw[3] | (raw[4]<<8));
                                unsigned short w2 = (unsigned short)(raw[7] | (raw[8]<<8));
                                reg_set("rated_bat_capacity_wh", (double)w0, "Wh", w0);
                                reg_set("rated_bat_voltage", round(w2*0.1*10.0)/10.0, "V", w2);
                            }
                        }
                    } else if (strcmp(cn, "zsui") == 0) {
                        unsigned char raw[32];
                        int rlen = b64_decode(co, raw, (int)sizeof(raw));
                        if (rlen >= 5) {
                            unsigned short v = (unsigned short)(raw[3] | (raw[4]<<8));
                            reg_set("zsui_raw", (double)v, "", v);
                        }
                    } else {
                        LOG_DEBUG("  unknown channel cn=%s", cn);
                    }
                }
            }
            p = obj_end;
        }
    }

    if (new_data) {
        pthread_mutex_lock(&g_state_lock);
        g_state.last_data = time(NULL);
        pthread_mutex_unlock(&g_state_lock);
        zabbix_insert();
        write_html();
    }
}

/* ================================================================
 * Parse MQTT PUBLISH body -> topic + payload
 * Returns 0 on success.
 * ================================================================ */
static int parse_publish(const unsigned char *body, int blen,
                          char *topic_out, int topic_max,
                          char *payload_out, int payload_max)
{
    int tlen;
    if (blen < 2) return -1;
    tlen = (body[0] << 8) | body[1];
    if (2+tlen > blen) return -1;
    if (tlen >= topic_max) tlen = topic_max-1;
    memcpy(topic_out, body+2, (size_t)tlen);
    topic_out[tlen] = '\0';
    /* QoS 0: no packet identifier; payload starts at 2+tlen */
    {
        int pstart = 2 + tlen;
        int plen = blen - pstart;
        /* skip leading null bytes */
        while (plen > 0 && body[pstart] == 0) { pstart++; plen--; }
        if (plen >= payload_max) plen = payload_max-1;
        memcpy(payload_out, body+pstart, (size_t)plen);
        payload_out[plen] = '\0';
    }
    return 0;
}

/* ================================================================
 * Poll thread: periodically send i=501
 * ================================================================ */
typedef struct {
    int fd;
    char device_id[64];
    /* Signalled by the dtu_prop_post handler once the dongle has announced
     * itself.  The poll thread blocks here so we never request channel data
     * while the dongle's internal Modbus cache is still cold. */
    pthread_mutex_t ready_mutex;
    pthread_cond_t  ready_cond;
    int             dtu_ready;   /* protected by ready_mutex */
} PollArgs;

static void *poll_thread(void *arg)
{
    PollArgs *pa = (PollArgs *)arg;
    int fd = pa->fd;
    char device_id[64];
    strncpy(device_id, pa->device_id, sizeof(device_id)-1);

    /* Wait until the dongle sends its dtu_prop_post self-identification,
     * meaning its internal Modbus poll cycle has completed at least once.
     * Cap at 30 s in case the dongle misbehaves, then poll anyway. */
    {
        struct timespec deadline;
        clock_gettime(CLOCK_REALTIME, &deadline);
        deadline.tv_sec += 30;

        pthread_mutex_lock(&pa->ready_mutex);
        while (!pa->dtu_ready) {
            int rc = pthread_cond_timedwait(&pa->ready_cond,
                                            &pa->ready_mutex, &deadline);
            if (rc == ETIMEDOUT) {
                LOG_WARN("  poll_thread: timed out waiting for dtu_prop_post, polling anyway");
                break;
            }
        }
        pthread_mutex_unlock(&pa->ready_mutex);
    }

    /* pa is no longer needed; the handle_client loop holds its own pointer
     * for signalling and will free it when the connection closes. */

    for (;;) {
        time_t last;
        pthread_mutex_lock(&g_state_lock);
        if (!g_state.connected) { pthread_mutex_unlock(&g_state_lock); break; }
        last = g_state.last_data;
        pthread_mutex_unlock(&g_state_lock);

        if (last && (time(NULL) - last) < 4) {
            sleep(2);
            continue;
        }

        pthread_mutex_lock(&g_conn_lock);
        if (g_active_fd != fd) { pthread_mutex_unlock(&g_conn_lock); break; }
        pthread_mutex_unlock(&g_conn_lock);

        send_get_all_channels(fd, device_id);
        sleep(POLL_INTERVAL);
    }
    return NULL;
}

/* ================================================================
 * Terminal dashboard (periodic stdout print)
 * ================================================================ */
static void *dashboard_thread(void *arg)
{
    (void)arg;
    for (;;) {
        int connected;
        char model[64], firmware[32], ip[40], last_data_s[32];
        int wifi;
        time_t last_data;
        int mode_v;
        RegVal *r;

        sleep(DASHBOARD_INTERVAL);

        pthread_mutex_lock(&g_state_lock);
        connected = g_state.connected;
        strncpy(model,    g_state.model,    sizeof(model)-1);
        strncpy(firmware, g_state.firmware, sizeof(firmware)-1);
        strncpy(ip,       g_state.ip,       sizeof(ip)-1);
        wifi      = g_state.wifi_signal;
        last_data = g_state.last_data;
        pthread_mutex_unlock(&g_state_lock);

        if (last_data)
            strftime(last_data_s, sizeof(last_data_s), "%H:%M:%S", localtime(&last_data));
        else
            strcpy(last_data_s, "never");

        r = reg_find("mode");
        mode_v = (r && r->valid) ? (int)r->value : -1;

{
            double pv_v, pv_a, pv_w, bat_v, bat_a, bat_s,
                   gr_v, gr_f, out_v, out_a, out_w, ld, it, dc;
            RegVal *rv;
            rv=reg_find("pv_voltage");  pv_v  = rv&&rv->valid ? rv->value : 0.0;
            rv=reg_find("pv_current");  pv_a  = rv&&rv->valid ? rv->value : 0.0;
            rv=reg_find("pv_power");    pv_w  = rv&&rv->valid ? rv->value : 0.0;
            rv=reg_find("bat_voltage"); bat_v = rv&&rv->valid ? rv->value : 0.0;
            rv=reg_find("bat_current"); bat_a = rv&&rv->valid ? rv->value : 0.0;
            rv=reg_find("bat_soc");     bat_s = rv&&rv->valid ? rv->value : 0.0;
            rv=reg_find("grid_voltage");gr_v  = rv&&rv->valid ? rv->value : 0.0;
            rv=reg_find("grid_freq");   gr_f  = rv&&rv->valid ? rv->value : 0.0;
            rv=reg_find("out_voltage"); out_v = rv&&rv->valid ? rv->value : 0.0;
            rv=reg_find("out_current"); out_a = rv&&rv->valid ? rv->value : 0.0;
            rv=reg_find("out_power");   out_w = rv&&rv->valid ? rv->value : 0.0;
            rv=reg_find("load_pct");    ld    = rv&&rv->valid ? rv->value : 0.0;
            rv=reg_find("inv_temp");    it    = rv&&rv->valid ? rv->value : 0.0;
            rv=reg_find("dcdc_temp");   dc    = rv&&rv->valid ? rv->value : 0.0;
            printf("\n================================================================\n");
            printf("  EASUN %s  |  WiFi:%d%%  %s  |  %s\n",
                model[0]?model:"?", wifi, ip[0]?ip:"?",
                connected?"LIVE":"OFFLINE");
            printf("  Mode: %s   Last data: %s\n", mode_name(mode_v), last_data_s);
            printf("================================================================\n");
            printf("  PV       %5.1f V  /  %.2f A  >  %.0f W\n",  pv_v, pv_a, pv_w);
            printf("  Battery  %5.1f V  /  %+.2f A  |  %.0f%% SOC\n", bat_v, bat_a, bat_s);
            printf("  Grid     %5.1f V  /  %.2f Hz\n", gr_v, gr_f);
            printf("  Output   %5.1f V  /  %.2f A  >  %.0f W  (%.1f%% load)\n",
                out_v, out_a, out_w, ld);
            printf("  Temp     Inv:%.1fC  DCDC:%.1fC\n", it, dc);
            printf("================================================================\n");
            fflush(stdout);
        }
    } /* for(;;) */
    return NULL;
}

/* ================================================================
 * Client handler
 * ================================================================ */
static void handle_client(int fd, struct sockaddr_in *addr)
{
    char device_id[64] = {0};
    char topic[256], payload[4096];
    unsigned char hdr[1], *body;
    int rlen;
    /* Shared with poll_thread; kept alive until the connection closes. */
    PollArgs *poll_args = NULL;

    LOG_INFO("New connection from %s:%d", inet_ntoa(addr->sin_addr), ntohs(addr->sin_port));

    for (;;) {
        int ptype;

        if (recv_exactly(fd, hdr, 1) < 0) break;
        ptype = hdr[0] >> 4;

        if (decode_remaining_length(fd, &rlen) < 0) break;
        if (rlen < 0 || rlen > 16384) break;

        body = (unsigned char *)malloc((size_t)(rlen+1));
        if (!body) break;
        body[rlen] = '\0';

        if (rlen > 0 && recv_exactly(fd, body, rlen) < 0) { free(body); break; }

        /* ---- CONNECT ---- */
        if (ptype == 1) {
            /* Protocol name length + name (e.g. "MQTT") */
            int pl, pos, cid_len;
            char raw_id[64];
            if (rlen < 10) { free(body); break; }
            pl = (body[0]<<8)|body[1];
            pos = 2 + pl + 4; /* skip proto_name + level + connect_flags + keepalive */
            if (pos+2 > rlen) { free(body); break; }
            cid_len = (body[pos]<<8)|body[pos+1];
            pos += 2;
            if (cid_len > 60) cid_len = 60;
            memcpy(raw_id, body+pos, (size_t)cid_len);
            raw_id[cid_len] = '\0';
            /* Strip "dtu_" prefix */
            if (strncmp(raw_id, "dtu_", 4) == 0)
                strncpy(device_id, raw_id+4, sizeof(device_id)-1);
            else
                strncpy(device_id, raw_id, sizeof(device_id)-1);

            mqtt_connack(fd);
            pthread_mutex_lock(&g_state_lock);
            strncpy(g_state.device_id, device_id, sizeof(g_state.device_id)-1);
            g_state.connected = 1;
            g_state.last_seen = time(NULL);
            pthread_mutex_unlock(&g_state_lock);
            pthread_mutex_lock(&g_conn_lock);
            g_active_fd = fd;
            pthread_mutex_unlock(&g_conn_lock);
            LOG_INFO("  CONNECT device_id=%s", device_id);
        }

        /* ---- SUBSCRIBE ---- */
        else if (ptype == 8) {
            int packet_id, n = 0, pos;
            if (rlen < 2) { free(body); break; }
            packet_id = (body[0]<<8)|body[1];
            pos = 2;
            while (pos < rlen) {
                int tl;
                if (pos+2 > rlen) break;
                tl = (body[pos]<<8)|body[pos+1];
                pos += 2 + tl + 1;
                n++;
            }
            mqtt_suback(fd, packet_id, n);

            if (device_id[0]) {
                PollArgs *pa = (PollArgs *)malloc(sizeof(PollArgs));
                pthread_t pt;
                if (pa) {
                    pa->fd = fd;
                    strncpy(pa->device_id, device_id, sizeof(pa->device_id)-1);
                    pa->dtu_ready = 0;
                    pthread_mutex_init(&pa->ready_mutex, NULL);
                    pthread_cond_init(&pa->ready_cond, NULL);
                    poll_args = pa;   /* keep for signalling from PUBLISH handler */
                    pthread_create(&pt, NULL, poll_thread, pa);
                    pthread_detach(pt);
                }
                LOG_INFO("  Polling started for %s (waiting for dtu_prop_post)", device_id);
            }
        }

        /* ---- PUBLISH (from dongle) ---- */
        else if (ptype == 3) {
            if (parse_publish(body, rlen, topic, sizeof(topic),
                              payload, sizeof(payload)) < 0) {
                free(body); continue;
            }

            {
                /* Parse JSON message */
                int msg_i = json_int(payload, "i", -1);
                char msg_t[16] = {0}, msg_s[16] = {0};
                json_str_copy(payload, "t", msg_t, sizeof(msg_t));
                json_str_copy(payload, "s", msg_s, sizeof(msg_s));

                /* ---- dev_prop_post / dtu_prop_post heartbeat ---- */
                if (strstr(topic, "dev_prop_post") && !strstr(topic, "reply")) {
                    char ack_topic[128], ack_pay[256], tok[16];
                    int msg_c = json_int(payload, "c", 1);
                    char b_buf[512];
                    /* Extract body object */
                    const char *bp = strstr(payload, "\"b\"");
                    int has_ct = 0;
                    if (bp) {
                        bp = strchr(bp, '{');
                        if (bp) {
                            int depth=0; const char *ep = bp;
                            while(*ep){if(*ep=='{')depth++;else if(*ep=='}'){depth--;if(!depth){ep++;break;}}ep++;}
                            int blen2=(int)(ep-bp); if(blen2>=(int)sizeof(b_buf))blen2=(int)sizeof(b_buf)-1;
                            memcpy(b_buf, bp, (size_t)blen2); b_buf[blen2]='\0';

                            /* Check if this prop_post contains a ct[] channel array
                             * (some dongles send channel data instead of device info). */
                            const char *ct_start = json_array_start(b_buf, "ct");
                            if (ct_start) {
                                /* Process the channel push like i=502 */
                                const char *cep = ct_start+1;
                                int cdepth = 1;
                                while (*cep && cdepth>0) {
                                    if (*cep=='[') cdepth++;
                                    else if (*cep==']') cdepth--;
                                    cep++;
                                }
                                {
                                    char ct_buf[4096];
                                    int clen = (int)(cep - ct_start);
                                    if (clen >= (int)sizeof(ct_buf)) clen = (int)sizeof(ct_buf)-1;
                                    memcpy(ct_buf, ct_start, (size_t)clen);
                                    ct_buf[clen] = '\0';
                                    process_channel_array(ct_buf);
                                    has_ct = 1;
                                }
                            } else {
                                /* Traditional device-info fields */
                                pthread_mutex_lock(&g_state_lock);
                                json_str_copy(b_buf, "md", g_state.model,    sizeof(g_state.model));
                                json_str_copy(b_buf, "sv", g_state.firmware, sizeof(g_state.firmware));
                                json_str_copy(b_buf, "mc", g_state.mac,      sizeof(g_state.mac));
                                json_str_copy(b_buf, "ip", g_state.ip,       sizeof(g_state.ip));
                                g_state.wifi_signal = json_int(b_buf, "rs", g_state.wifi_signal);
                                g_state.last_seen   = time(NULL);
                                pthread_mutex_unlock(&g_state_lock);
                            }
                        }
                    }
                    random_token(tok, 9);
                    if (strstr(topic, "dtu_prop_post"))
                        snprintf(ack_topic, sizeof(ack_topic), "dtu/%s/sub/event/dtu_prop_post_reply", device_id);
                    else
                        snprintf(ack_topic, sizeof(ack_topic), "dtu/%s/sub/event/dev_prop_post_reply", device_id);
                    snprintf(ack_pay, sizeof(ack_pay),
                        "{\"c\":%d,\"t\":\"%s\",\"s\":\"%s\",\"i\":%d,\"e\":0}",
                        msg_c, msg_t, tok,
                        strstr(topic,"dtu_prop_post") ? 2102 : (msg_i >= 0 ? msg_i+1 : 102));
                    mqtt_publish(fd, ack_topic, ack_pay);

                    if (has_ct) {
                        LOG_INFO("  + prop_post (channel push) processed");
                    } else {
                        pthread_mutex_lock(&g_state_lock);
                        LOG_INFO("  + prop_post model=%s fw=%s wifi=%d%% ip=%s",
                            g_state.model, g_state.firmware,
                            g_state.wifi_signal, g_state.ip);
                        pthread_mutex_unlock(&g_state_lock);
                    }

                    /* Unblock the poll thread only on dtu_prop_post (i=2101):
                     * that is when the dongle's Modbus cache is warm. */
                    if (strstr(topic, "dtu_prop_post") && poll_args) {
                        pthread_mutex_lock(&poll_args->ready_mutex);
                        poll_args->dtu_ready = 1;
                        pthread_cond_signal(&poll_args->ready_cond);
                        pthread_mutex_unlock(&poll_args->ready_mutex);
                        LOG_INFO("  + dtu_prop_post received - poll loop unblocked");
                    }
                }

                /* ---- dev_rpc_reply i=502 ---- */
                else if (strstr(topic, "dev_rpc_reply") && msg_i == 502) {
                    const char *ct_start = json_array_start(payload, "ct");
                    if (ct_start) {
                        /* find the matching ] */
                        const char *ep = ct_start+1;
                        int depth = 1;
                        while (*ep && depth>0) {
                            if (*ep=='[') depth++;
                            else if (*ep==']') depth--;
                            ep++;
                        }
                        {
                            char ct_buf[4096];
                            int clen = (int)(ep - ct_start);
                            if (clen >= (int)sizeof(ct_buf)) clen = (int)sizeof(ct_buf)-1;
                            memcpy(ct_buf, ct_start, (size_t)clen);
                            ct_buf[clen] = '\0';
                            process_channel_array(ct_buf);
                        }
                        LOG_INFO("  + i=502 all-channels processed");
                    } else {
                        LOG_WARN("  i=502 but no ct[] found");
                    }
                }

                /* ---- PINGREQ ---- */
                else {
                    LOG_DEBUG("  Unhandled: topic=%s i=%d", topic, msg_i);
                }
            }
        }

        /* ---- PINGREQ ---- */
        else if (ptype == 12) {
            mqtt_pingresp(fd);
        }

        free(body);
    }

    close(fd);
    pthread_mutex_lock(&g_state_lock);
    g_state.connected = 0;
    pthread_mutex_unlock(&g_state_lock);
    pthread_mutex_lock(&g_conn_lock);
    if (g_active_fd == fd) g_active_fd = -1;
    pthread_mutex_unlock(&g_conn_lock);

    /* Wake the poll thread if it is still waiting (e.g. dongle disconnected
     * before ever sending dtu_prop_post), then release the shared args. */
    if (poll_args) {
        struct timespec ts_wait;
        pthread_mutex_lock(&poll_args->ready_mutex);
        poll_args->dtu_ready = 1;          /* any value; thread checks connected flag */
        pthread_cond_signal(&poll_args->ready_cond);
        pthread_mutex_unlock(&poll_args->ready_mutex);
        /* Give the poll thread a moment to observe connected=0 and exit
         * before we destroy the primitives it may still hold. */
        ts_wait.tv_sec  = 0;
        ts_wait.tv_nsec = 50000000L;  /* 50 ms */
        nanosleep(&ts_wait, NULL);
        pthread_cond_destroy(&poll_args->ready_cond);
        pthread_mutex_destroy(&poll_args->ready_mutex);
        free(poll_args);
        poll_args = NULL;
    }
    LOG_INFO("Disconnected %s:%d", inet_ntoa(addr->sin_addr), ntohs(addr->sin_port));
}

/* ================================================================
 * Entry point
 * ================================================================ */
int main(void)
{
    int srv_fd;
    struct sockaddr_in srv_addr;
    pthread_t dash_thread;
    int opt = 1;

    srand((unsigned)time(NULL));

    /* Block SIGPIPE globally so a send() to a closed socket returns EPIPE
     * instead of killing the process.  This is the portable POSIX approach
     * that works on Linux, FreeBSD, macOS, and every other POSIX platform.
     * We complement it with MSG_NOSIGNAL on Linux and SO_NOSIGPIPE on BSDs
     * in the send/accept paths above. */
    signal(SIGPIPE, SIG_IGN);

    memset(&g_state, 0, sizeof(g_state));
    soc_load_state();

    printf("-===============================================-\n");
    printf("-   Easun SMH-III MQTT Monitor  (C edition)    -\n");
    printf("-   MQTT  > port %d                            -\n", MQTT_PORT);
    printf("-   HTML  > %s                    -\n", HTML_PATH);
    printf("-   DB    > %s                     -\n", ZABBIX_DB);
    printf("-===============================================-\n\n");
    printf("Point the WiFi dongle at this machine's IP on port %d.\n\n", MQTT_PORT);

    /* Write an initial placeholder HTML */
    write_html();

    /* Start dashboard thread */
    pthread_create(&dash_thread, NULL, dashboard_thread, NULL);
    pthread_detach(dash_thread);

    /* Open MQTT listen socket */
    srv_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (srv_fd < 0) { perror("socket"); return 1; }
    setsockopt(srv_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&srv_addr, 0, sizeof(srv_addr));
    srv_addr.sin_family      = AF_INET;
    srv_addr.sin_addr.s_addr = INADDR_ANY;
    srv_addr.sin_port        = htons(MQTT_PORT);

    if (bind(srv_fd, (struct sockaddr *)&srv_addr, sizeof(srv_addr)) < 0) {
        perror("bind"); return 1;
    }
    if (listen(srv_fd, 5) < 0) { perror("listen"); return 1; }

    LOG_INFO("MQTT broker listening on 0.0.0.0:%d", MQTT_PORT);

    /* Accept loop - one client at a time (dongle only connects once) */
    for (;;) {
        struct sockaddr_in cli_addr;
        socklen_t cli_len = sizeof(cli_addr);
        int cli_fd = accept(srv_fd, (struct sockaddr *)&cli_addr, &cli_len);
        if (cli_fd < 0) {
            if (errno == EINTR) continue;
            perror("accept");
            continue;
        }
        /* On BSDs (FreeBSD, macOS) set SO_NOSIGPIPE per-socket so that
         * writing to a closed dongle connection returns EPIPE instead of
         * raising SIGPIPE.  On Linux MSG_NOSIGNAL in send() does the same
         * job; the #define above makes it 0 on platforms that lack it. */
#ifndef SO_NOSIGPIPE_UNAVAILABLE
        {
            int on = 1;
            setsockopt(cli_fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
        }
#endif
        handle_client(cli_fd, &cli_addr);
    }

    close(srv_fd);
    return 0;
}
