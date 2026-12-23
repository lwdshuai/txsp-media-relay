#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#undef LOG_TAG
#undef LOG_DOMAIN
#include <hilog/log.h>
#undef LOG_TAG
#undef LOG_DOMAIN
#define LOG_TAG "RelayHook"
#define LOG_DOMAIN 0xD001100

#define RELAY_HOST_PORT "YOUR_RELAY_HOST:8601"
#define RELAY_API_KEY "rk_00000000000000000000000000000000"

// curl constants
#define CURLOPT_URL 10002
#define CURLOPT_HTTPHEADER 10023
#define CURLOPT_CURLU 10282
#define CURLOPT_PROTOCOLS 181
#define CURLOPT_REDIR_PROTOCOLS 182
#define CURLOPT_PROTOCOLS_STR 10318
#define CURLOPT_REDIR_PROTOCOLS_STR 10319
#define CURLUPART_URL 0

struct curl_slist {
    char *data;
    struct curl_slist *next;
};

typedef int (*fn_curl_easy_setopt)(void *curl, int option, ...);
typedef int (*fn_curl_easy_perform)(void *curl);
typedef void (*fn_curl_easy_cleanup)(void *curl);
typedef struct curl_slist *(*fn_curl_slist_append)(struct curl_slist *list, const char *str);
typedef void (*fn_curl_slist_free_all)(struct curl_slist *list);
typedef int (*fn_curl_url_set)(void *url_handle, int part, const char *content, unsigned int flags);
typedef int (*fn_curl_multi_add_handle)(void *multi_handle, void *curl_handle);
typedef void *(*fn_dlopen)(const char *filename, int flags);
typedef void *(*fn_dlsym)(void *handle, const char *symbol);

static char g_plat[32] = "";
static char g_bundle[128] = "";
static char g_dev_id[64] = "";
static char g_model[64] = "";
static int g_log_fd = -1;
static int g_log_writes = 0;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_hook_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;

// System curl slot (libcurl_shared_http3.z.so used by libhttp.z.so & libcollaboration_rcp_native.z.so)
static fn_curl_easy_setopt g_sys_setopt = NULL;
static fn_curl_easy_perform g_sys_perform = NULL;
static fn_curl_easy_cleanup g_sys_cleanup = NULL;
static fn_curl_slist_append g_sys_slist_append = NULL;
static fn_curl_slist_free_all g_sys_slist_free = NULL;
static fn_curl_url_set g_sys_url_set = NULL;
static fn_curl_multi_add_handle g_sys_multi_add = NULL;

// System curl slot 2 (libcurl_shared.z.so used by libhttp_client.z.so / RCP)
static fn_curl_easy_setopt g_sys2_setopt = NULL;
static fn_curl_easy_perform g_sys2_perform = NULL;
static fn_curl_easy_cleanup g_sys2_cleanup = NULL;
static fn_curl_slist_append g_sys2_slist_append = NULL;
static fn_curl_slist_free_all g_sys2_slist_free = NULL;
static fn_curl_url_set g_sys2_url_set = NULL;
static fn_curl_multi_add_handle g_sys2_multi_add = NULL;

// App curl slot (app-bundled libcurl.so used by libmctoplayersdk.so, libntkhttp.so, etc.)
static fn_curl_easy_setopt g_app_setopt = NULL;
static fn_curl_easy_perform g_app_perform = NULL;
static fn_curl_easy_cleanup g_app_cleanup = NULL;
static fn_curl_slist_append g_app_slist_append = NULL;
static fn_curl_slist_free_all g_app_slist_free = NULL;
static fn_curl_url_set g_app_url_set = NULL;
static fn_curl_multi_add_handle g_app_multi_add = NULL;

static void hook_log(const char *fmt, ...);
typedef void *(*fn_qad_create)(void);
typedef int (*fn_qad_open)(void *p, void *a1, void *a2, void *a3, void *a4, void *a5);
typedef void (*fn_qad_finished_cb)(void *p, int item_idx, void *ud);
typedef int (*fn_qad_set_finished_cb)(void *p, fn_qad_finished_cb cb, void *ud);
typedef void (*fn_qad_state_cb)(void *p, int state, int err, void *ud);
typedef int (*fn_qad_set_state_cb)(void *p, fn_qad_state_cb cb, void *ud);
typedef int (*fn_qad_start)(void *p);
typedef int (*fn_qad_mute)(void *p, int mute);
static fn_qad_create g_orig_qad_create = NULL;
static fn_qad_create g_orig_qad_preloader = NULL;
static fn_qad_open g_orig_qad_open = NULL;
static fn_qad_set_finished_cb g_orig_qad_set_fin = NULL;
static fn_qad_set_state_cb g_orig_qad_set_state = NULL;
static fn_qad_start g_orig_qad_start = NULL;
static fn_qad_mute g_orig_qad_mute = NULL;
static void *g_qad_last_player = NULL;
static fn_qad_finished_cb g_qad_fin_cb = NULL;
static void *g_qad_fin_ud = NULL;
static fn_qad_state_cb g_qad_state_cb = NULL;
static void *g_qad_state_ud = NULL;
static void my_qad_state_proxy(void *p, int state, int err, void *ud) {
    hook_log("[txsp:qad_state] player=%p state=%d err=%d ud=%p", p, state, err, ud);
    if (g_qad_state_cb) g_qad_state_cb(p, state, err, ud);
}
static void *my_qad_create(void) {
    void *p = g_orig_qad_create ? g_orig_qad_create() : NULL;
    g_qad_last_player = p;
    return p;
}
static void *my_qad_preloader(void) {
    return NULL;
}
static int my_qad_open(void *p, void *a1, void *a2, void *a3, void *a4, void *a5) {
    if (g_orig_qad_mute) g_orig_qad_mute(p, 1);
    return g_orig_qad_open ? g_orig_qad_open(p, a1, a2, a3, a4, a5) : -1;
}
static int my_qad_set_fin(void *p, fn_qad_finished_cb cb, void *ud) {
    g_qad_last_player = p;
    g_qad_fin_cb = cb;
    g_qad_fin_ud = ud;
    return g_orig_qad_set_fin ? g_orig_qad_set_fin(p, cb, ud) : 0;
}
static int my_qad_set_state(void *p, fn_qad_state_cb cb, void *ud) {
    g_qad_last_player = p;
    g_qad_state_cb = cb;
    g_qad_state_ud = ud;
    return g_orig_qad_set_state ? g_orig_qad_set_state(p, my_qad_state_proxy, ud) : 0;
}
static int my_qad_start(void *p) {
    if (g_orig_qad_mute) g_orig_qad_mute(p, 1);
    int r = g_orig_qad_start ? g_orig_qad_start(p) : 0;
    if (p == g_qad_last_player) {
        if (g_qad_fin_cb) {
            hook_log("[txsp:qad_skip] firing fin_cb & state=5 player=%p", p);
            g_qad_fin_cb(p, 0, g_qad_fin_ud);
        }
        if (g_qad_state_cb) {
            g_qad_state_cb(p, 5, 0, g_qad_state_ud);
        }
    }
    return r;
}


static fn_dlopen g_orig_dlopen = NULL;
static void refresh_all_gots(void);
static fn_dlsym g_orig_dlsym = NULL;

static void hook_log(const char *fmt, ...) {
    char msg[896];
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    struct timespec ts;
    struct tm tm_now;
    clock_gettime(CLOCK_REALTIME, &ts);
    localtime_r(&ts.tv_sec, &tm_now);
    int n = snprintf(buf, sizeof(buf), "[%02d:%02d:%02d.%03ld] %s",
                     tm_now.tm_hour, tm_now.tm_min, tm_now.tm_sec, ts.tv_nsec / 1000000L, msg);
    if (n < 0) return;
    OH_LOG_Print(LOG_APP, LOG_INFO, LOG_DOMAIN, LOG_TAG, "%{public}s", buf);
    pthread_mutex_lock(&g_log_mu);
    if (g_log_fd < 0) {
        g_log_fd = open("/data/storage/el2/base/files/relay_hook.log", O_WRONLY | O_CREAT | O_APPEND, 0644);
    }
    if (g_log_fd >= 0) {
        if ((++g_log_writes % 100) == 0) {
            struct stat st;
            if (fstat(g_log_fd, &st) == 0 && st.st_size > 512 * 1024) {
                ftruncate(g_log_fd, 0);
                lseek(g_log_fd, 0, SEEK_SET);
            }
        }
        size_t len = strlen(buf);
        if (len < sizeof(buf) - 1) {
            buf[len] = '\n';
            write(g_log_fd, buf, len + 1);
        }
    }
    pthread_mutex_unlock(&g_log_mu);
}

static void init_device_model(void) {
    if (g_model[0] != '\0') return;
    typedef const char *(*fn_dev_str)(void);
    void *h = dlopen("libdeviceinfo_ndk.z.so", RTLD_LAZY);
    if (h) {
        fn_dev_str get_model = (fn_dev_str)dlsym(h, "OH_GetProductModel");
        const char *m = get_model ? get_model() : NULL;
        if (!m || !m[0]) {
            fn_dev_str get_mkt = (fn_dev_str)dlsym(h, "OH_GetMarketName");
            m = get_mkt ? get_mkt() : NULL;
        }
        if (m && m[0]) {
            size_t j = 0;
            for (size_t i = 0; m[i] && j + 1 < sizeof(g_model); i++) {
                unsigned char ch = (unsigned char)m[i];
                if (ch >= 0x20 && ch != '\r' && ch != '\n') g_model[j++] = (char)ch;
            }
            g_model[j] = '\0';
        }
    }
    if (g_model[0] == '\0') {
        int mfd = open("/proc/device-tree/model", O_RDONLY);
        if (mfd >= 0) {
            ssize_t n = read(mfd, g_model, sizeof(g_model) - 1);
            close(mfd);
            if (n > 0) {
                g_model[n] = '\0';
                while (n > 0 && (unsigned char)g_model[n - 1] < 0x20) g_model[--n] = '\0';
            }
        }
    }
    if (g_model[0] == '\0') strcpy(g_model, "HarmonyOS");
}

static void init_identity(void) {
    if (g_plat[0] != '\0') return;
    int fd = open("/proc/self/cmdline", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, g_bundle, sizeof(g_bundle) - 1);
        close(fd);
        if (n > 0) g_bundle[n] = '\0';
    }
    if (strstr(g_bundle, "videohm")) strcpy(g_plat, "txsp");
    else strcpy(g_plat, "unknown");

    const char *id_path = "/data/storage/el2/base/files/.relay_hm_devid";
    int dfd = open(id_path, O_RDONLY);
    if (dfd >= 0) {
        ssize_t n = read(dfd, g_dev_id, sizeof(g_dev_id) - 1);
        close(dfd);
        if (n > 6) {
            g_dev_id[n] = '\0';
            while (n > 0 && (g_dev_id[n - 1] == '\n' || g_dev_id[n - 1] == '\r' || g_dev_id[n - 1] == ' ')) {
                g_dev_id[--n] = '\0';
            }
        } else {
            g_dev_id[0] = '\0';
        }
    }
    if (g_dev_id[0] == '\0') {
        uint8_t rnd[16];
        int ufd = open("/dev/urandom", O_RDONLY);
        if (ufd >= 0) {
            read(ufd, rnd, sizeof(rnd));
            close(ufd);
        }
        snprintf(g_dev_id, sizeof(g_dev_id), "hm_");
        for (int i = 0; i < 16; i++) {
            snprintf(g_dev_id + 3 + i * 2, sizeof(g_dev_id) - 3 - i * 2, "%02x", rnd[i]);
        }
        int wfd = open(id_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (wfd >= 0) {
            write(wfd, g_dev_id, strlen(g_dev_id));
            close(wfd);
        }
    }
    init_device_model();
}


// 跟踪每个 curl handle 和 curl_url handle 的路由状态及受管 header 链表
#define MAX_HANDLES 512
typedef struct {
    void *handle;
    int routed;
    int is_sys;
    struct curl_slist *owned_slist;
    struct curl_slist *orig_slist;
} HandleState;

static HandleState g_handles[MAX_HANDLES];
static void *g_routed_curlu[256];

static HandleState *get_or_alloc_handle(void *h, int is_sys, int create) {
    for (int i = 0; i < MAX_HANDLES; i++) {
        if (g_handles[i].handle == h) return &g_handles[i];
    }
    if (!create) return NULL;
    for (int i = 0; i < MAX_HANDLES; i++) {
        if (g_handles[i].handle == NULL) {
            g_handles[i].handle = h;
            g_handles[i].routed = 0;
            g_handles[i].is_sys = is_sys;
            g_handles[i].owned_slist = NULL;
            g_handles[i].orig_slist = NULL;
            return &g_handles[i];
        }
    }
    return NULL;
}

static void mark_curlu_routed(void *u, int routed) {
    if (!u) return;
    pthread_mutex_lock(&g_mu);
    int empty = -1;
    for (int i = 0; i < 256; i++) {
        if (g_routed_curlu[i] == u) {
            if (!routed) g_routed_curlu[i] = NULL;
            pthread_mutex_unlock(&g_mu);
            return;
        }
        if (empty < 0 && g_routed_curlu[i] == NULL) empty = i;
    }
    if (routed && empty >= 0) g_routed_curlu[empty] = u;
    pthread_mutex_unlock(&g_mu);
}

static int is_curlu_routed(void *u) {
    if (!u) return 0;
    int found = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < 256; i++) {
        if (g_routed_curlu[i] == u) { found = 1; break; }
    }
    pthread_mutex_unlock(&g_mu);
    return found;
}

static int str_casestr(const char *hay, const char *needle) {
    if (!hay || !needle) return 0;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        if (strncasecmp(p, needle, nlen) == 0) return 1;
    }
    return 0;
}

static int host_eq_or_suffix(const char *host, const char *dom) {
    size_t hl = strlen(host);
    size_t dl = strlen(dom);
    if (hl == dl) return strcasecmp(host, dom) == 0;
    if (hl > dl && host[hl - dl - 1] == '.') {
        return strcasecmp(host + (hl - dl), dom) == 0;
    }
    return 0;
}

// 根据当前平台与 host+path 判断是否重写进 media-relay-go，返回 1 并写入 out_buf
static int rewrite_url_if_needed(const char *orig_url, char *out_buf, size_t out_sz) {
    if (!orig_url || !orig_url[0]) return 0;
    init_identity();
    if (strstr(orig_url, RELAY_HOST_PORT) || strstr(orig_url, "/_p/")) return 0;

    const char *scheme_end = strstr(orig_url, "://");
    if (!scheme_end) return 0;
    size_t scheme_len = (size_t)(scheme_end - orig_url);
    if (scheme_len == 0 || scheme_len > 8) return 0;
    char scheme[16];
    memcpy(scheme, orig_url, scheme_len);
    scheme[scheme_len] = '\0';
    if (strcasecmp(scheme, "http") != 0 && strcasecmp(scheme, "https") != 0) return 0;

    const char *host_start = scheme_end + 3;
    const char *path_start = strpbrk(host_start, "/?#");
    size_t host_len = path_start ? (size_t)(path_start - host_start) : strlen(host_start);
    if (host_len == 0 || host_len >= 256) return 0;
    char host_port[256];
    memcpy(host_port, host_start, host_len);
    host_port[host_len] = '\0';

    char host[256];
    strcpy(host, host_port);
    char *colon = strchr(host, ':');
    if (colon) *colon = '\0';

    const char *rest = path_start ? path_start : "/";
    if (rest[0] == '?') {
        // "/?..." normalization handled when building URL
    }

    int mode = 0; // 0=skip, 1=__host, 2=__ad, 3=__upd
    if (strcmp(g_plat, "txsp") == 0) {
        if (str_casestr(rest, "/check_update") || str_casestr(rest, "/app_upgrade")) {
            mode = 3;
        } else if ((host_eq_or_suffix(host, "video.qq.com") || host_eq_or_suffix(host, "v.qq.com")) &&
                   (str_casestr(rest, "getvinfo") || str_casestr(rest, "/getvi") ||
                    str_casestr(rest, "/getvkey") || str_casestr(rest, "/getvbkey") ||
                    str_casestr(rest, "batchvinfo") || str_casestr(rest, "getckc") ||
                    str_casestr(rest, "/drm"))) {
            mode = 1;
        }
    }

    if (mode == 0) {
        if (strcmp(g_plat, "txsp") == 0) {
            hook_log("[%s:pass] %.240s", g_plat, orig_url);
        }
        return 0;
    }

    const char *slash_prefix = (rest[0] == '/') ? "" : "/";
    if (mode == 2) {
        snprintf(out_buf, out_sz,
                 "http://%s/_rk/%s/_p/%s/app/_/__ad/%s%s%s",
                 RELAY_HOST_PORT, RELAY_API_KEY, g_plat, host, slash_prefix, rest);
    } else if (mode == 3) {
        snprintf(out_buf, out_sz,
                 "http://%s/_rk/%s/_p/%s/app/_/__upd/%s%s%s",
                 RELAY_HOST_PORT, RELAY_API_KEY, g_plat, host, slash_prefix, rest);
    } else {
        snprintf(out_buf, out_sz,
                 "http://%s/_rk/%s/_p/%s/app/_/__host/%s/%s%s%s",
                 RELAY_HOST_PORT, RELAY_API_KEY, g_plat, scheme, host, slash_prefix, rest);
    }
    return 1;
}


static inline fn_curl_easy_setopt get_slot_setopt(int slot) {
    return slot == 1 ? g_sys_setopt : (slot == 2 ? g_sys2_setopt : g_app_setopt);
}
static inline fn_curl_easy_cleanup get_slot_cleanup(int slot) {
    return slot == 1 ? g_sys_cleanup : (slot == 2 ? g_sys2_cleanup : g_app_cleanup);
}
static inline fn_curl_slist_append get_slot_slist_append(int slot) {
    return slot == 1 ? g_sys_slist_append : (slot == 2 ? g_sys2_slist_append : g_app_slist_append);
}
static inline fn_curl_slist_free_all get_slot_slist_free(int slot) {
    return slot == 1 ? g_sys_slist_free : (slot == 2 ? g_sys2_slist_free : g_app_slist_free);
}
static inline const char *get_slot_tag(int slot) {
    return slot == 1 ? "sys" : (slot == 2 ? "sys2" : "app");
}


static struct curl_slist *build_injected_slist(struct curl_slist *orig, int is_sys) {
    fn_curl_slist_append appender = get_slot_slist_append(is_sys);
    if (!appender) appender = g_sys_slist_append ? g_sys_slist_append : (g_sys2_slist_append ? g_sys2_slist_append : g_app_slist_append);
    if (!appender) return orig;

    init_identity();
    struct curl_slist *nl = NULL;
    for (struct curl_slist *p = orig; p != NULL; p = p->next) {
        if (!p->data) continue;
        nl = appender(nl, p->data);
    }
    char h1[128], h2[128], h3[64], h4[128];
    snprintf(h1, sizeof(h1), "X-Relay-Device: %s", g_dev_id);
    snprintf(h2, sizeof(h2), "X-Relay-Key: %s", RELAY_API_KEY);
    snprintf(h3, sizeof(h3), "X-Relay-OS: HarmonyOS");
    snprintf(h4, sizeof(h4), "X-Relay-Model: %s", g_model[0] ? g_model : "HarmonyOS");
    nl = appender(nl, h1);
    nl = appender(nl, h2);
    nl = appender(nl, h3);
    nl = appender(nl, h4);
    return nl;
}

static void free_owned_slist(HandleState *st) {
    if (!st || !st->owned_slist) return;
    fn_curl_slist_free_all freer = get_slot_slist_free(st->is_sys);
    if (!freer) freer = g_sys_slist_free ? g_sys_slist_free : (g_sys2_slist_free ? g_sys2_slist_free : g_app_slist_free);
    if (freer) freer(st->owned_slist);
    st->owned_slist = NULL;
}

static void ensure_headers_before_perform(void *curl, int is_sys) {
    fn_curl_easy_setopt real_setopt = get_slot_setopt(is_sys);
    if (!real_setopt) return;
    pthread_mutex_lock(&g_mu);
    HandleState *st = get_or_alloc_handle(curl, is_sys, 0);
    if (st && st->routed) {
        if (!st->owned_slist) {
            struct curl_slist *nl = build_injected_slist(st->orig_slist, is_sys);
            st->owned_slist = nl;
            pthread_mutex_unlock(&g_mu);
            if (is_sys == 0) {
                static int inj_cnt = 0;
                if (inj_cnt < 10) {
                    inj_cnt++;
                    hook_log("[app:inj] curl=%p nl=%p app_slist=%p orig=%p", curl, nl, (void *)g_app_slist_append, st->orig_slist);
                }
            }
            real_setopt(curl, CURLOPT_HTTPHEADER, nl);
            return;
        }
    }
    pthread_mutex_unlock(&g_mu);
}

static int handle_curl_setopt(void *curl, int option, void *arg, int is_sys) {
    fn_curl_easy_setopt real_setopt = get_slot_setopt(is_sys);
    if (!real_setopt) return 0;

    if (option == CURLOPT_URL && arg != NULL) {
        const char *url = (const char *)arg;
        char new_url[4096];
        int rw = rewrite_url_if_needed(url, new_url, sizeof(new_url));
        if (rw) {
            pthread_mutex_lock(&g_mu);
            HandleState *st = get_or_alloc_handle(curl, is_sys, 1);
            if (st) st->routed = 1;
            pthread_mutex_unlock(&g_mu);
            hook_log("[%s:%s] URL -> %.220s", g_plat, get_slot_tag(is_sys), new_url);
            real_setopt(curl, CURLOPT_PROTOCOLS, 3L);
            real_setopt(curl, CURLOPT_REDIR_PROTOCOLS, 3L);
            return real_setopt(curl, option, new_url);
        } else if (strstr(url, RELAY_HOST_PORT)) {
            pthread_mutex_lock(&g_mu);
            HandleState *st = get_or_alloc_handle(curl, is_sys, 1);
            if (st) st->routed = 1;
            pthread_mutex_unlock(&g_mu);
        }
    } else if (option == CURLOPT_CURLU && arg != NULL) {
        if (is_curlu_routed(arg)) {
            pthread_mutex_lock(&g_mu);
            HandleState *st = get_or_alloc_handle(curl, is_sys, 1);
            if (st) st->routed = 1;
            pthread_mutex_unlock(&g_mu);
            real_setopt(curl, CURLOPT_PROTOCOLS, 3L);
            real_setopt(curl, CURLOPT_REDIR_PROTOCOLS, 3L);
        }
    } else if (option == CURLOPT_HTTPHEADER) {
        struct curl_slist *orig = (struct curl_slist *)arg;
        pthread_mutex_lock(&g_mu);
        HandleState *st = get_or_alloc_handle(curl, is_sys, 1);
        if (st) {
            st->orig_slist = orig;
            if (st->routed) {
                free_owned_slist(st);
                struct curl_slist *nl = build_injected_slist(orig, is_sys);
                st->owned_slist = nl;
                pthread_mutex_unlock(&g_mu);
                return real_setopt(curl, option, nl);
            }
        }
        pthread_mutex_unlock(&g_mu);
    } else if (option == CURLOPT_PROTOCOLS || option == CURLOPT_REDIR_PROTOCOLS) {
        long p = (long)(uintptr_t)arg;
        p |= 3L;
        return real_setopt(curl, option, (void *)(uintptr_t)p);
    } else if (option == CURLOPT_PROTOCOLS_STR || option == CURLOPT_REDIR_PROTOCOLS_STR) {
        return real_setopt(curl, option, "http,https");
    }

    return real_setopt(curl, option, arg);
}

static int my_sys_setopt(void *curl, int option, ...) {
    va_list ap;
    va_start(ap, option);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    return handle_curl_setopt(curl, option, arg, 1);
}
static int my_sys2_setopt(void *curl, int option, ...) {
    va_list ap;
    va_start(ap, option);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    return handle_curl_setopt(curl, option, arg, 2);
}
static int my_app_setopt(void *curl, int option, ...) {
    va_list ap;
    va_start(ap, option);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    return handle_curl_setopt(curl, option, arg, 0);
}

static int my_sys_url_set(void *u, int part, const char *content, unsigned int flags) {
    if (part == CURLUPART_URL && content != NULL) {
        char new_url[4096];
        if (rewrite_url_if_needed(content, new_url, sizeof(new_url))) {
            mark_curlu_routed(u, 1);
            hook_log("[%s:sys_curlu] URL -> %.220s", g_plat, new_url);
            return g_sys_url_set ? g_sys_url_set(u, part, new_url, flags) : 0;
        }
    }
    return g_sys_url_set ? g_sys_url_set(u, part, content, flags) : 0;
}

static int my_sys2_url_set(void *u, int part, const char *content, unsigned int flags) {
    if (part == CURLUPART_URL && content != NULL) {
        char new_url[4096];
        if (rewrite_url_if_needed(content, new_url, sizeof(new_url))) {
            mark_curlu_routed(u, 1);
            hook_log("[%s:sys2_curlu] URL -> %.220s", g_plat, new_url);
            return g_sys2_url_set ? g_sys2_url_set(u, part, new_url, flags) : 0;
        }
    }
    return g_sys2_url_set ? g_sys2_url_set(u, part, content, flags) : 0;
}

static int my_app_url_set(void *u, int part, const char *content, unsigned int flags) {
    if (part == CURLUPART_URL && content != NULL) {
        char new_url[4096];
        if (rewrite_url_if_needed(content, new_url, sizeof(new_url))) {
            mark_curlu_routed(u, 1);
            hook_log("[%s:app_curlu] URL -> %.220s", g_plat, new_url);
            return g_app_url_set ? g_app_url_set(u, part, new_url, flags) : 0;
        }
    }
    return g_app_url_set ? g_app_url_set(u, part, content, flags) : 0;
}

static int my_sys_perform(void *curl) {
    ensure_headers_before_perform(curl, 1);
    return g_sys_perform ? g_sys_perform(curl) : 0;
}

static int my_sys2_perform(void *curl) {
    ensure_headers_before_perform(curl, 2);
    return g_sys2_perform ? g_sys2_perform(curl) : 0;
}

static int my_app_perform(void *curl) {
    ensure_headers_before_perform(curl, 0);
    return g_app_perform ? g_app_perform(curl) : 0;
}

static int my_sys_multi_add(void *mh, void *curl) {
    ensure_headers_before_perform(curl, 1);
    return g_sys_multi_add ? g_sys_multi_add(mh, curl) : 0;
}

static int my_sys2_multi_add(void *mh, void *curl) {
    ensure_headers_before_perform(curl, 2);
    return g_sys2_multi_add ? g_sys2_multi_add(mh, curl) : 0;
}

static int my_app_multi_add(void *mh, void *curl) {
    ensure_headers_before_perform(curl, 0);
    return g_app_multi_add ? g_app_multi_add(mh, curl) : 0;
}

static void handle_cleanup(void *curl, int is_sys) {
    pthread_mutex_lock(&g_mu);
    HandleState *st = get_or_alloc_handle(curl, is_sys, 0);
    if (st) {
        free_owned_slist(st);
        st->handle = NULL;
    }
    pthread_mutex_unlock(&g_mu);
    fn_curl_easy_cleanup cleaner = get_slot_cleanup(is_sys);
    if (cleaner) cleaner(curl);
}

static void my_sys_cleanup(void *curl) { handle_cleanup(curl, 1); }
static void my_sys2_cleanup(void *curl) { handle_cleanup(curl, 2); }
static void my_app_cleanup(void *curl) { handle_cleanup(curl, 0); }


static void *my_dlsym(void *handle, const char *symbol) {
    if (!g_orig_dlsym) return NULL;
    void *sym = g_orig_dlsym(handle, symbol);
    if (!sym || !symbol) return sym;


    int is_curl_sym = (strcmp(symbol, "curl_easy_setopt") == 0 ||
                       strcmp(symbol, "curl_url_set") == 0 ||
                       strcmp(symbol, "curl_easy_perform") == 0 ||
                       strcmp(symbol, "curl_multi_add_handle") == 0 ||
                       strcmp(symbol, "curl_easy_cleanup") == 0);
    if (is_curl_sym) {
        Dl_info dli;
        if (dladdr(sym, &dli) && dli.dli_fname) {
            if (strstr(dli.dli_fname, "libcurl_shared_http3")) {
                void *syscurl = g_orig_dlopen ? g_orig_dlopen("libcurl_shared_http3.z.so", RTLD_NOLOAD) : NULL;
                if (syscurl) {
                    if (!g_sys_slist_append) g_sys_slist_append = (fn_curl_slist_append)g_orig_dlsym(syscurl, "curl_slist_append");
                    if (!g_sys_slist_free) g_sys_slist_free = (fn_curl_slist_free_all)g_orig_dlsym(syscurl, "curl_slist_free_all");
                }
                if (strcmp(symbol, "curl_easy_setopt") == 0) { if (!g_sys_setopt) g_sys_setopt = (fn_curl_easy_setopt)sym; return (void *)my_sys_setopt; }
                if (strcmp(symbol, "curl_url_set") == 0) { if (!g_sys_url_set) g_sys_url_set = (fn_curl_url_set)sym; return (void *)my_sys_url_set; }
                if (strcmp(symbol, "curl_easy_perform") == 0) { if (!g_sys_perform) g_sys_perform = (fn_curl_easy_perform)sym; return (void *)my_sys_perform; }
                if (strcmp(symbol, "curl_multi_add_handle") == 0) { if (!g_sys_multi_add) g_sys_multi_add = (fn_curl_multi_add_handle)sym; return (void *)my_sys_multi_add; }
                if (strcmp(symbol, "curl_easy_cleanup") == 0) { if (!g_sys_cleanup) g_sys_cleanup = (fn_curl_easy_cleanup)sym; return (void *)my_sys_cleanup; }
            } else if (strstr(dli.dli_fname, "libcurl_shared.z.so")) {
                void *syscurl2 = g_orig_dlopen ? g_orig_dlopen("libcurl_shared.z.so", RTLD_NOLOAD) : NULL;
                if (syscurl2) {
                    if (!g_sys2_slist_append) g_sys2_slist_append = (fn_curl_slist_append)g_orig_dlsym(syscurl2, "curl_slist_append");
                    if (!g_sys2_slist_free) g_sys2_slist_free = (fn_curl_slist_free_all)g_orig_dlsym(syscurl2, "curl_slist_free_all");
                }
                if (strcmp(symbol, "curl_easy_setopt") == 0) { if (!g_sys2_setopt) g_sys2_setopt = (fn_curl_easy_setopt)sym; return (void *)my_sys2_setopt; }
                if (strcmp(symbol, "curl_url_set") == 0) { if (!g_sys2_url_set) g_sys2_url_set = (fn_curl_url_set)sym; return (void *)my_sys2_url_set; }
                if (strcmp(symbol, "curl_easy_perform") == 0) { if (!g_sys2_perform) g_sys2_perform = (fn_curl_easy_perform)sym; return (void *)my_sys2_perform; }
                if (strcmp(symbol, "curl_multi_add_handle") == 0) { if (!g_sys2_multi_add) g_sys2_multi_add = (fn_curl_multi_add_handle)sym; return (void *)my_sys2_multi_add; }
                if (strcmp(symbol, "curl_easy_cleanup") == 0) { if (!g_sys2_cleanup) g_sys2_cleanup = (fn_curl_easy_cleanup)sym; return (void *)my_sys2_cleanup; }
            } else if (strncmp(dli.dli_fname, "/data/", 6) == 0) {
                void *appcurl = g_orig_dlopen ? g_orig_dlopen(dli.dli_fname, RTLD_NOLOAD) : NULL;
                if (appcurl) {
                    if (!g_app_slist_append) g_app_slist_append = (fn_curl_slist_append)g_orig_dlsym(appcurl, "curl_slist_append");
                    if (!g_app_slist_free) g_app_slist_free = (fn_curl_slist_free_all)g_orig_dlsym(appcurl, "curl_slist_free_all");
                }
                if (strcmp(symbol, "curl_easy_setopt") == 0) { if (!g_app_setopt) g_app_setopt = (fn_curl_easy_setopt)sym; return (void *)my_app_setopt; }
                if (strcmp(symbol, "curl_url_set") == 0) { if (!g_app_url_set) g_app_url_set = (fn_curl_url_set)sym; return (void *)my_app_url_set; }
                if (strcmp(symbol, "curl_easy_perform") == 0) { if (!g_app_perform) g_app_perform = (fn_curl_easy_perform)sym; return (void *)my_app_perform; }
                if (strcmp(symbol, "curl_multi_add_handle") == 0) { if (!g_app_multi_add) g_app_multi_add = (fn_curl_multi_add_handle)sym; return (void *)my_app_multi_add; }
                if (strcmp(symbol, "curl_easy_cleanup") == 0) { if (!g_app_cleanup) g_app_cleanup = (fn_curl_easy_cleanup)sym; return (void *)my_app_cleanup; }
            }
        }
    }
    return sym;
}

static int sym_matches(const char *sym, const char *target) {
    size_t len = strlen(target);
    return strncmp(sym, target, len) == 0 && (sym[len] == '\0' || sym[len] == '@');
}

static uintptr_t fix_dyn_ptr(uintptr_t val, uintptr_t base, uintptr_t max_vaddr) {
    if (val == 0) return 0;
    if (val < max_vaddr) return base + val;
    return val;
}

static int patch_got_slot(void **slot, void *new_fn, void **orig_out) {
    if (!slot || !new_fn) return 0;
    void *cur = *slot;
    if (cur == new_fn) return 0;
    if (orig_out && *orig_out == NULL) *orig_out = cur;
    uintptr_t ps = (uintptr_t)sysconf(_SC_PAGESIZE);
    uintptr_t page = (uintptr_t)slot & ~(ps - 1);
    if (mprotect((void *)page, ps, PROT_READ | PROT_WRITE) != 0) {
        return 0;
    }
    __atomic_store_n(slot, new_fn, __ATOMIC_SEQ_CST);
    return 1;
}

static void scan_module_got(const char *name, uintptr_t base, const Elf64_Phdr *phdr, Elf64_Half phnum);
static void refresh_all_gots(void);

static void process_rela_table(const Elf64_Rela *rela, size_t cnt, const Elf64_Sym *symtab, const char *strtab,
                               uintptr_t base, int is_sys_curl, int is_dlopen_only) {
    if (!rela || !symtab || !strtab) return;
    for (size_t i = 0; i < cnt; i++) {
        uint32_t rtype = ELF64_R_TYPE(rela[i].r_info);
        if (rtype != 1026 /* R_AARCH64_JUMP_SLOT */ && rtype != 1025 /* R_AARCH64_GLOB_DAT */) continue;
        uint32_t symidx = ELF64_R_SYM(rela[i].r_info);
        const char *sname = strtab + symtab[symidx].st_name;
        void **slot = (void **)(base + rela[i].r_offset);

        if (is_dlopen_only) {
            continue;
        }

        if (is_sys_curl == 1) {
            if (sym_matches(sname, "curl_easy_setopt")) patch_got_slot(slot, (void *)my_sys_setopt, (void **)&g_sys_setopt);
            else if (sym_matches(sname, "curl_url_set")) patch_got_slot(slot, (void *)my_sys_url_set, (void **)&g_sys_url_set);
            else if (sym_matches(sname, "curl_easy_perform")) patch_got_slot(slot, (void *)my_sys_perform, (void **)&g_sys_perform);
            else if (sym_matches(sname, "curl_multi_add_handle")) patch_got_slot(slot, (void *)my_sys_multi_add, (void **)&g_sys_multi_add);
            else if (sym_matches(sname, "curl_easy_cleanup")) patch_got_slot(slot, (void *)my_sys_cleanup, (void **)&g_sys_cleanup);
            else if (sym_matches(sname, "curl_slist_append") && g_sys_slist_append == NULL) g_sys_slist_append = (fn_curl_slist_append)(*slot);
            else if (sym_matches(sname, "curl_slist_free_all") && g_sys_slist_free == NULL) g_sys_slist_free = (fn_curl_slist_free_all)(*slot);
        } else if (is_sys_curl == 2) {
            if (sym_matches(sname, "curl_easy_setopt")) patch_got_slot(slot, (void *)my_sys2_setopt, (void **)&g_sys2_setopt);
            else if (sym_matches(sname, "curl_url_set")) patch_got_slot(slot, (void *)my_sys2_url_set, (void **)&g_sys2_url_set);
            else if (sym_matches(sname, "curl_easy_perform")) patch_got_slot(slot, (void *)my_sys2_perform, (void **)&g_sys2_perform);
            else if (sym_matches(sname, "curl_multi_add_handle")) patch_got_slot(slot, (void *)my_sys2_multi_add, (void **)&g_sys2_multi_add);
            else if (sym_matches(sname, "curl_easy_cleanup")) patch_got_slot(slot, (void *)my_sys2_cleanup, (void **)&g_sys2_cleanup);
            else if (sym_matches(sname, "curl_slist_append") && g_sys2_slist_append == NULL) g_sys2_slist_append = (fn_curl_slist_append)(*slot);
            else if (sym_matches(sname, "curl_slist_free_all") && g_sys2_slist_free == NULL) g_sys2_slist_free = (fn_curl_slist_free_all)(*slot);
        } else {
            if (sym_matches(sname, "curl_easy_setopt")) patch_got_slot(slot, (void *)my_app_setopt, (void **)&g_app_setopt);
            else if (sym_matches(sname, "curl_url_set")) patch_got_slot(slot, (void *)my_app_url_set, (void **)&g_app_url_set);
            else if (sym_matches(sname, "curl_easy_perform")) patch_got_slot(slot, (void *)my_app_perform, (void **)&g_app_perform);
            else if (sym_matches(sname, "curl_multi_add_handle")) patch_got_slot(slot, (void *)my_app_multi_add, (void **)&g_app_multi_add);
            else if (sym_matches(sname, "curl_easy_cleanup")) patch_got_slot(slot, (void *)my_app_cleanup, (void **)&g_app_cleanup);
            else if (sym_matches(sname, "curl_slist_append") && g_app_slist_append == NULL) g_app_slist_append = (fn_curl_slist_append)(*slot);
            else if (sym_matches(sname, "curl_slist_free_all") && g_app_slist_free == NULL) g_app_slist_free = (fn_curl_slist_free_all)(*slot);
            else if (strcmp(g_plat, "txsp") == 0 && sym_matches(sname, "CreateQADMediaPlayer")) {
                patch_got_slot(slot, (void *)my_qad_create, (void **)&g_orig_qad_create);
            }
            else if (strcmp(g_plat, "txsp") == 0 && sym_matches(sname, "CreateQADPreloader")) {
                patch_got_slot(slot, (void *)my_qad_preloader, (void **)&g_orig_qad_preloader);
            }
            else if (strcmp(g_plat, "txsp") == 0 && sym_matches(sname, "OpenMediaPlayerForQADMediaPlayer")) {
                patch_got_slot(slot, (void *)my_qad_open, (void **)&g_orig_qad_open);
            }
            else if (strcmp(g_plat, "txsp") == 0 && sym_matches(sname, "SetOnItemPlayFinishedCallbackForQADMediaPlayer")) {
                patch_got_slot(slot, (void *)my_qad_set_fin, (void **)&g_orig_qad_set_fin);
            }
            else if (strcmp(g_plat, "txsp") == 0 && sym_matches(sname, "SetOnStateChangeCallbackForQADMediaPlayer")) {
                patch_got_slot(slot, (void *)my_qad_set_state, (void **)&g_orig_qad_set_state);
            }
            else if (strcmp(g_plat, "txsp") == 0 && sym_matches(sname, "StartForQADMediaPlayer")) {
                patch_got_slot(slot, (void *)my_qad_start, (void **)&g_orig_qad_start);
            }
            else if (strcmp(g_plat, "txsp") == 0 && sym_matches(sname, "SetAudioMuteForQADMediaPlayer")) {
                if (!g_orig_qad_mute) g_orig_qad_mute = (fn_qad_mute)(*slot);
            }
            else if (strcmp(sname, "dlsym") == 0) patch_got_slot(slot, (void *)my_dlsym, (void **)&g_orig_dlsym);
        }
    }
}

static void scan_module_got(const char *name, uintptr_t base, const Elf64_Phdr *phdr, Elf64_Half phnum) {
    if (!name || !name[0] || !phdr) return;
    if (strstr(name, "librelayhook.so") || strstr(name, "ld-musl") || strstr(name, "libc.so") ||
        strstr(name, "[vdso]") || strstr(name, "libcurl_shared") || strstr(name, "/libcurl.so")) {
        return;
    }

    int is_sys = (strncmp(name, "/system/", 8) == 0 || strncmp(name, "/vendor/", 8) == 0);
    int is_sys_curl_caller = 0;
    int is_dlopen_caller = 0;
    if (is_sys) {
        if (strstr(name, "libhttp.z.so") || strstr(name, "libcollaboration_rcp_native") || strstr(name, "librcp.z.so")) {
            is_sys_curl_caller = 1;
        } else if (strstr(name, "libhttp_client.z.so") || strstr(name, "libhttp_interceptor_http.z.so") || strstr(name, "librcp_c.so")) {
            is_sys_curl_caller = 2;
        } else {
            return;
        }
    }

    uintptr_t max_vaddr = 0;
    const Elf64_Dyn *dyn = NULL;
    for (Elf64_Half i = 0; i < phnum; i++) {
        if (phdr[i].p_type == PT_LOAD) {
            uintptr_t end = phdr[i].p_vaddr + phdr[i].p_memsz;
            if (end > max_vaddr) max_vaddr = end;
        } else if (phdr[i].p_type == PT_DYNAMIC) {
            dyn = (const Elf64_Dyn *)(base + phdr[i].p_vaddr);
        }
    }
    if (!dyn || max_vaddr == 0) return;

    uintptr_t strtab_v = 0, symtab_v = 0, jmprel_v = 0, rela_v = 0;
    size_t pltrelsz = 0, relasz = 0;
    int pltrel_type = DT_RELA;

    for (const Elf64_Dyn *d = dyn; d->d_tag != DT_NULL; d++) {
        switch (d->d_tag) {
            case DT_STRTAB: strtab_v = d->d_un.d_ptr; break;
            case DT_SYMTAB: symtab_v = d->d_un.d_ptr; break;
            case DT_JMPREL: jmprel_v = d->d_un.d_ptr; break;
            case DT_PLTRELSZ: pltrelsz = d->d_un.d_val; break;
            case DT_PLTREL: pltrel_type = (int)d->d_un.d_val; break;
            case DT_RELA: rela_v = d->d_un.d_ptr; break;
            case DT_RELASZ: relasz = d->d_un.d_val; break;
        }
    }

    const char *strtab = (const char *)fix_dyn_ptr(strtab_v, base, max_vaddr);
    const Elf64_Sym *symtab = (const Elf64_Sym *)fix_dyn_ptr(symtab_v, base, max_vaddr);
    if (!strtab || !symtab) return;

    if (jmprel_v && pltrelsz && pltrel_type == DT_RELA) {
        const Elf64_Rela *jmprel = (const Elf64_Rela *)fix_dyn_ptr(jmprel_v, base, max_vaddr);
        process_rela_table(jmprel, pltrelsz / sizeof(Elf64_Rela), symtab, strtab, base, is_sys_curl_caller, is_dlopen_caller);
    }
    if (rela_v && relasz) {
        const Elf64_Rela *rela = (const Elf64_Rela *)fix_dyn_ptr(rela_v, base, max_vaddr);
        process_rela_table(rela, relasz / sizeof(Elf64_Rela), symtab, strtab, base, is_sys_curl_caller, is_dlopen_caller);
    }
}

static int iter_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size; (void)data;
    scan_module_got(info->dlpi_name, info->dlpi_addr, info->dlpi_phdr, info->dlpi_phnum);
    return 0;
}

static void resolve_curl_slist_helpers(void) {
    if (g_sys_setopt && (!g_sys_slist_append || !g_sys_slist_free)) {
        void *syscurl = dlopen("libcurl_shared_http3.z.so", RTLD_NOLOAD);
        if (syscurl) {
            if (!g_sys_slist_append) g_sys_slist_append = (fn_curl_slist_append)dlsym(syscurl, "curl_slist_append");
            if (!g_sys_slist_free) g_sys_slist_free = (fn_curl_slist_free_all)dlsym(syscurl, "curl_slist_free_all");
        }
    }
    if (g_sys2_setopt && (!g_sys2_slist_append || !g_sys2_slist_free)) {
        void *syscurl2 = dlopen("libcurl_shared.z.so", RTLD_NOLOAD);
        if (syscurl2) {
            if (!g_sys2_slist_append) g_sys2_slist_append = (fn_curl_slist_append)dlsym(syscurl2, "curl_slist_append");
            if (!g_sys2_slist_free) g_sys2_slist_free = (fn_curl_slist_free_all)dlsym(syscurl2, "curl_slist_free_all");
        }
    }
    if (g_app_setopt && (!g_app_slist_append || !g_app_slist_free)) {
        void *appcurl = dlopen("libcurl.so", RTLD_NOLOAD);
        if (appcurl) {
            if (!g_app_slist_append) g_app_slist_append = (fn_curl_slist_append)dlsym(appcurl, "curl_slist_append");
            if (!g_app_slist_free) g_app_slist_free = (fn_curl_slist_free_all)dlsym(appcurl, "curl_slist_free_all");
        }
    }
}

static void refresh_all_gots(void) {
    pthread_mutex_lock(&g_hook_mu);
    resolve_curl_slist_helpers();
    dl_iterate_phdr(iter_cb, NULL);
    pthread_mutex_unlock(&g_hook_mu);
}

static void *watch_thread(void *arg) {
    (void)arg;
    // 前 15 秒高频捕获 lazy dlopen 加载的系统/业务网络模块，之后降至低频兜底
    for (int i = 0; i < 300; i++) {
        refresh_all_gots();
        usleep(50000);
    }
    while (1) {
        refresh_all_gots();
        usleep(1000000);
    }
    return NULL;
}

__attribute__((constructor))
static void relay_hook_init(void) {
    if (!g_orig_dlopen) g_orig_dlopen = dlopen;
    if (!g_orig_dlsym) g_orig_dlsym = dlsym;
    init_identity();
    // 若系统 curl 已在，预取其 slist_append / free_all
    void *syscurl = dlopen("libcurl_shared_http3.z.so", RTLD_NOLOAD);
    if (syscurl) {
        if (!g_sys_slist_append) g_sys_slist_append = (fn_curl_slist_append)dlsym(syscurl, "curl_slist_append");
        if (!g_sys_slist_free) g_sys_slist_free = (fn_curl_slist_free_all)dlsym(syscurl, "curl_slist_free_all");
    }
    refresh_all_gots();
    hook_log("init ok: bundle=%s plat=%s dev=%s sys_setopt=%p sys2_setopt=%p app_setopt=%p",
             g_bundle, g_plat, g_dev_id, (void *)g_sys_setopt, (void *)g_sys2_setopt, (void *)g_app_setopt);

    pthread_t tid;
    if (pthread_create(&tid, NULL, watch_thread, NULL) == 0) {
        pthread_detach(tid);
    }
}
