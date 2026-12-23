#define _GNU_SOURCE
#include <android/log.h>
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define LOG_TAG "TxspCurlHook"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

typedef int (*curl_easy_setopt_fn)(void *, int, uintptr_t, uintptr_t);
typedef void *(*dlopen_fn)(const char *, int);
typedef void *(*android_dlopen_ext_fn)(const char *, int, const void *);

static curl_easy_setopt_fn g_orig_curl_easy_setopt = NULL;
static dlopen_fn g_orig_dlopen = NULL;
static android_dlopen_ext_fn g_orig_android_dlopen_ext = NULL;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_tvk_curl_hooked = 0;
static volatile int g_log_cnt = 0;

extern void *android_dlopen_ext(const char *filename, int flag, const void *extinfo) __attribute__((weak));

static void scan_libs(void);

static const char *rewrite_txsp_url(const char *url, char *buf, size_t bufsz) {
    if (!url || !buf || bufsz < 128) return NULL;
    if (strstr(url, "YOUR_RELAY_HOST:") != NULL) return NULL;

    const char *p = NULL;
    if (strncmp(url, "https://", 8) == 0) p = url + 8;
    else if (strncmp(url, "http://", 7) == 0) p = url + 7;
    else return NULL;

    static const char *const hosts[] = {
        "vv.video.qq.com",
        "vv6.video.qq.com",
        "bkvv.video.qq.com",
        "bkvv6.video.qq.com",
        "testvv.video.qq.com",
        NULL
    };
    for (int i = 0; hosts[i]; i++) {
        size_t hlen = strlen(hosts[i]);
        if (strncmp(p, hosts[i], hlen) == 0) {
            const char *after = p + hlen;
            const char *rest = NULL;
            if (*after == '/') {
                rest = after + 1;
            } else if (strncmp(after, ":443/", 5) == 0) {
                rest = after + 5;
            } else if (*after == '\0') {
                rest = "";
            }
            if (rest != NULL) {
                snprintf(buf, bufsz,
                         "http://YOUR_RELAY_HOST:8601/_rk/rk_00000000000000000000000000000000/_p/txsp/app/vv/%s",
                         rest);
                return buf;
            }
        }
    }
    return NULL;
}

static int hook_curl_easy_setopt(void *curl, int option, uintptr_t arg, uintptr_t arg2) {
    if (!g_orig_curl_easy_setopt) return 0;
    if (option == 10002 /* CURLOPT_URL */ && arg != 0) {
        const char *url = (const char *)arg;
        char buf[4096];
        const char *rewritten = rewrite_txsp_url(url, buf, sizeof(buf));
        if (rewritten) {
            if (g_log_cnt < 300) {
                g_log_cnt++;
                LOGI("TXSP_CURL_REWRITE: %s -> %s", url, rewritten);
            }
            g_orig_curl_easy_setopt(curl, 64 /* CURLOPT_SSL_VERIFYPEER */, 0, 0);
            g_orig_curl_easy_setopt(curl, 81 /* CURLOPT_SSL_VERIFYHOST */, 0, 0);
            return g_orig_curl_easy_setopt(curl, option, (uintptr_t)rewritten, arg2);
        } else if (g_log_cnt < 300 &&
                   !strstr(url, ".png") && !strstr(url, ".jpg") &&
                   !strstr(url, ".webp") && !strstr(url, ".avif") &&
                   (strstr(url, "getvinfo") || strstr(url, "vv") ||
                    strstr(url, "video.qq.com") || strstr(url, "YOUR_RELAY_HOST"))) {
            g_log_cnt++;
            LOGI("TXSP_CURL_PASS: %s", url);
        }
    } else if ((option == 181 /* CURLOPT_PROTOCOLS */ || option == 182 /* CURLOPT_REDIR_PROTOCOLS */) && arg != 0) {
        arg |= 1; /* ensure CURLPROTO_HTTP allowed */
    }
    return g_orig_curl_easy_setopt(curl, option, arg, arg2);
}

static void *hook_dlopen(const char *filename, int flag) {
    void *ret = g_orig_dlopen ? g_orig_dlopen(filename, flag) : dlopen(filename, flag);
    if (ret && !g_tvk_curl_hooked) {
        scan_libs();
    }
    return ret;
}

static void *hook_android_dlopen_ext(const char *filename, int flag, const void *extinfo) {
    void *ret = g_orig_android_dlopen_ext
                    ? g_orig_android_dlopen_ext(filename, flag, extinfo)
                    : (android_dlopen_ext ? android_dlopen_ext(filename, flag, extinfo) : dlopen(filename, flag));
    if (ret && !g_tvk_curl_hooked) {
        scan_libs();
    }
    return ret;
}

#if defined(__aarch64__)
static void install_curl_inline_hook(void *target) {
    if (!target || g_tvk_curl_hooked) return;
    uint32_t *insns = (uint32_t *)target;
    LOGI("TVK curl_easy_setopt @%p insns=%08x %08x %08x %08x",
         target, insns[0], insns[1], insns[2], insns[3]);
    int ok_tvk = (insns[0] == 0xa9b07bfdU && insns[1] == 0x910003fdU);
    if (!ok_tvk) {
        LOGI("TVK curl_easy_setopt unexpected prologue, skip");
        g_tvk_curl_hooked = 1;
        return;
    }
    uint32_t *tramp = (uint32_t *)mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tramp == MAP_FAILED) {
        LOGI("TVK trampoline mmap failed");
        return;
    }
    tramp[0] = insns[0];
    tramp[1] = insns[1];
    tramp[2] = insns[2];
    tramp[3] = insns[3];
    tramp[4] = 0x58000050U; /* LDR x16, #8 */
    tramp[5] = 0xd61f0200U; /* BR x16 */
    *(uint64_t *)(&tramp[6]) = (uint64_t)((uintptr_t)target + 16);
    __builtin___clear_cache((char *)tramp, (char *)tramp + 32);
    g_orig_curl_easy_setopt = (curl_easy_setopt_fn)tramp;

    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    uintptr_t p_start = ((uintptr_t)target) & ~((uintptr_t)ps - 1);
    uintptr_t p_end = (((uintptr_t)target) + 15) & ~((uintptr_t)ps - 1);
    size_t p_len = (p_end - p_start) + (size_t)ps;
    if (mprotect((void *)p_start, p_len, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
        insns[0] = 0x58000050U; /* LDR x16, #8 */
        insns[1] = 0xd61f0200U; /* BR x16 */
        *(uint64_t *)(&insns[2]) = (uint64_t)(uintptr_t)hook_curl_easy_setopt;
        __builtin___clear_cache((char *)target, (char *)target + 16);
        mprotect((void *)p_start, p_len, PROT_READ | PROT_EXEC);
        g_tvk_curl_hooked = 1;
        LOGI("TVK curl_easy_setopt inline hook installed (pure txspcurl)!");
    } else {
        LOGI("TVK curl_easy_setopt mprotect failed");
    }
}

static void replace_got_slot(void **slot, void *replacement) {
    if (!slot || !replacement || *slot == replacement) return;
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    uintptr_t page = ((uintptr_t)slot) & ~((uintptr_t)ps - 1);
    if (mprotect((void *)page, (size_t)ps, PROT_READ | PROT_WRITE) == 0) {
        *slot = replacement;
        __builtin___clear_cache((char *)slot, (char *)slot + sizeof(void *));
    }
}

static void patch_dlopen_rela(uintptr_t base, const Elf64_Rela *rels, size_t cnt,
                              const Elf64_Sym *symtab, const char *strtab) {
    for (size_t i = 0; i < cnt; i++) {
        uint32_t rtype = (uint32_t)ELF64_R_TYPE(rels[i].r_info);
        if (rtype != R_AARCH64_JUMP_SLOT && rtype != R_AARCH64_GLOB_DAT) continue;
        uint32_t sym_idx = (uint32_t)ELF64_R_SYM(rels[i].r_info);
        const char *sname = strtab + symtab[sym_idx].st_name;
        void **slot = (void **)(base + rels[i].r_offset);
        if (strcmp(sname, "dlopen") == 0) {
            if (*slot != (void *)hook_dlopen) {
                if (!g_orig_dlopen) g_orig_dlopen = (dlopen_fn)*slot;
                replace_got_slot(slot, (void *)hook_dlopen);
            }
        } else if (strcmp(sname, "android_dlopen_ext") == 0) {
            if (*slot != (void *)hook_android_dlopen_ext) {
                if (!g_orig_android_dlopen_ext) g_orig_android_dlopen_ext = (android_dlopen_ext_fn)*slot;
                replace_got_slot(slot, (void *)hook_android_dlopen_ext);
            }
        }
    }
}

static uintptr_t dyn_ptr(uintptr_t base, Elf64_Addr val) {
    if (base > 0x10000000ULL && val >= base) return (uintptr_t)val;
    return base + (uintptr_t)val;
}

static int phdr_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    (void)data;
    if (!info->dlpi_name || !info->dlpi_name[0]) return 0;
    if (strstr(info->dlpi_name, "libtxspcurl.so") != NULL) return 0;

    int is_tvk = (strstr(info->dlpi_name, "libtvkplayer.so") != NULL);
    int is_holder = (strstr(info->dlpi_name, "libnativeloader.so") != NULL ||
                     strstr(info->dlpi_name, "/data/app/") != NULL ||
                     strstr(info->dlpi_name, "/data/user/") != NULL);
    if (!is_tvk && !is_holder) return 0;

    uintptr_t base = (uintptr_t)info->dlpi_addr;
    const Elf64_Dyn *dyn = NULL;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dyn = (const Elf64_Dyn *)(base + info->dlpi_phdr[i].p_vaddr);
            break;
        }
    }
    if (!dyn) return 0;

    const char *strtab = NULL;
    const Elf64_Sym *symtab = NULL;
    const uint32_t *hash_tab = NULL;
    uintptr_t jmprel = 0, reltab = 0;
    size_t pltrelsz = 0, relsz = 0;

    for (const Elf64_Dyn *d = dyn; d->d_tag != DT_NULL; d++) {
        switch (d->d_tag) {
            case DT_STRTAB: strtab = (const char *)dyn_ptr(base, d->d_un.d_ptr); break;
            case DT_SYMTAB: symtab = (const Elf64_Sym *)dyn_ptr(base, d->d_un.d_ptr); break;
            case DT_HASH: hash_tab = (const uint32_t *)dyn_ptr(base, d->d_un.d_ptr); break;
            case DT_JMPREL: jmprel = dyn_ptr(base, d->d_un.d_ptr); break;
            case DT_PLTRELSZ: pltrelsz = (size_t)d->d_un.d_val; break;
            case DT_RELA: reltab = dyn_ptr(base, d->d_un.d_ptr); break;
            case DT_RELASZ: relsz = (size_t)d->d_un.d_val; break;
        }
    }
    if (!strtab || !symtab) return 0;

    if (is_tvk && !g_tvk_curl_hooked) {
        void *target = NULL;
        if (hash_tab) {
            uint32_t nchain = hash_tab[1];
            if (nchain > 0 && nchain < 200000) {
                for (uint32_t i = 0; i < nchain; i++) {
                    if (ELF64_ST_TYPE(symtab[i].st_info) == STT_FUNC && symtab[i].st_shndx != SHN_UNDEF) {
                        const char *sn = strtab + symtab[i].st_name;
                        if (strcmp(sn, "curl_easy_setopt") == 0) {
                            target = (void *)(base + symtab[i].st_value);
                            break;
                        }
                    }
                }
            }
        }
        if (!target) {
            void *h = dlopen(info->dlpi_name, RTLD_NOLOAD);
            if (h) target = dlsym(h, "curl_easy_setopt");
        }
        if (target) {
            install_curl_inline_hook(target);
        }
    }

    if (!g_tvk_curl_hooked) {
        if (jmprel && pltrelsz) {
            patch_dlopen_rela(base, (const Elf64_Rela *)jmprel, pltrelsz / sizeof(Elf64_Rela), symtab, strtab);
        }
        if (reltab && relsz) {
            patch_dlopen_rela(base, (const Elf64_Rela *)reltab, relsz / sizeof(Elf64_Rela), symtab, strtab);
        }
    }
    return 0;
}
#endif

static void scan_libs(void) {
#if defined(__aarch64__)
    if (pthread_mutex_trylock(&g_lock) != 0) return;
    if (!g_tvk_curl_hooked) {
        dl_iterate_phdr(phdr_cb, NULL);
    }
    pthread_mutex_unlock(&g_lock);
#endif
}

static void *watcher_fn(void *arg) {
    (void)arg;
    for (int i = 0; i < 150 && !g_tvk_curl_hooked; i++) {
        usleep(100000);
        scan_libs();
    }
    while (!g_tvk_curl_hooked) {
        usleep(500000);
        scan_libs();
    }
    LOGI("watcher finished: g_tvk_curl_hooked=%d", g_tvk_curl_hooked);
    return NULL;
}

__attribute__((constructor))
static void txspcurl_init(void) {
    LOGI("TxspCurlHook init (pure curl hook, NO SigKiller / NO seccomp)");
    scan_libs();
    pthread_t tid;
    if (pthread_create(&tid, NULL, watcher_fn, NULL) == 0) {
        pthread_detach(tid);
    }
}
