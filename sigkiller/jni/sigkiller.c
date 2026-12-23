#define _GNU_SOURCE
#include <jni.h>
#include <android/dlext.h>
#include <android/log.h>
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <netdb.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#if defined(__aarch64__) || defined(__arm__)
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#if defined(__aarch64__)
#ifndef __NR_newfstatat
#define __NR_newfstatat 79
#endif
#ifndef __NR_statx
#define __NR_statx 291
#endif
#ifndef __NR_readlinkat
#define __NR_readlinkat 78
#endif
#ifndef __NR_rt_sigaction
#define __NR_rt_sigaction 134
#endif
#ifndef __NR_rt_sigprocmask
#define __NR_rt_sigprocmask 135
#endif
#ifndef __NR_seccomp
#define __NR_seccomp 277
#endif
#define NR_RT_SIGACTION __NR_rt_sigaction
#define NR_RT_SIGPROCMASK __NR_rt_sigprocmask
#else
#ifndef __NR_open
#define __NR_open 5
#endif
#ifndef __NR_access
#define __NR_access 33
#endif
#ifndef __NR_stat
#define __NR_stat 106
#endif
#ifndef __NR_lstat
#define __NR_lstat 107
#endif
#ifndef __NR_stat64
#define __NR_stat64 195
#endif
#ifndef __NR_lstat64
#define __NR_lstat64 196
#endif
#ifndef __NR_openat
#define __NR_openat 322
#endif
#ifndef __NR_fstatat64
#define __NR_fstatat64 327
#endif
#ifndef __NR_faccessat
#define __NR_faccessat 334
#endif
#ifndef __NR_statx
#define __NR_statx 397
#endif
#ifndef __NR_readlink
#define __NR_readlink 85
#endif
#ifndef __NR_readlinkat
#define __NR_readlinkat 332
#endif
#ifndef __NR_seccomp
#define __NR_seccomp 383
#endif
#ifndef __NR_rt_sigaction
#define __NR_rt_sigaction 174
#endif
#ifndef __NR_rt_sigprocmask
#define __NR_rt_sigprocmask 175
#endif
#define NR_RT_SIGACTION __NR_rt_sigaction
#define NR_RT_SIGPROCMASK __NR_rt_sigprocmask
#endif
#ifndef SECCOMP_SET_MODE_FILTER
#define SECCOMP_SET_MODE_FILTER 1
#endif
#ifndef SECCOMP_FILTER_FLAG_TSYNC
#define SECCOMP_FILTER_FLAG_TSYNC (1UL << 0)
#endif

typedef struct {
    void *k_sa_handler;
    unsigned long k_sa_flags;
    void (*k_sa_restorer)(void);
#if defined(__aarch64__)
    uint64_t k_sa_mask;
#else
    /* Linux ARM32 uapi sigaction: 8-byte sa_mask at offset 12 (sizeof=20), no EABI 8-byte padding */
    uint64_t k_sa_mask __attribute__((packed, aligned(4)));
#endif
} KernelSigaction;

#if defined(__aarch64__)
_Static_assert(sizeof(KernelSigaction) == 32 && offsetof(KernelSigaction, k_sa_mask) == 24, "arm64 KernelSigaction ABI mismatch");
#elif defined(__arm__)
_Static_assert(sizeof(KernelSigaction) == 20 && offsetof(KernelSigaction, k_sa_mask) == 12, "arm32 KernelSigaction ABI mismatch");
#endif
#endif

#define LOG_TAG "SigKillerNative"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

#if defined(__LP64__)
#define ElfW_Ehdr Elf64_Ehdr
#define ElfW_Phdr Elf64_Phdr
#define ElfW_Dyn  Elf64_Dyn
#define ElfW_Sym  Elf64_Sym
#define ElfW_Rela Elf64_Rela
#define ELF_R_SYM(i)  ELF64_R_SYM(i)
#define ELF_R_TYPE(i) ELF64_R_TYPE(i)
#define R_JUMP_SLOT   R_AARCH64_JUMP_SLOT
#define R_GLOB_DAT    R_AARCH64_GLOB_DAT
#else
#define ElfW_Ehdr Elf32_Ehdr
#define ElfW_Phdr Elf32_Phdr
#define ElfW_Dyn  Elf32_Dyn
#define ElfW_Sym  Elf32_Sym
#define ElfW_Rel  Elf32_Rel
#define ELF_R_SYM(i)  ELF32_R_SYM(i)
#define ELF_R_TYPE(i) ELF32_R_TYPE(i)
#define R_JUMP_SLOT   R_ARM_JUMP_SLOT
#define R_GLOB_DAT    R_ARM_GLOB_DAT
#endif

static char g_orig_apk_path[512] = {0};
static char g_fake_apk_path[512] = {0};
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_watcher_started = 0;

#define MAX_APP_RANGES 256
typedef struct {
    uintptr_t start;
    uintptr_t end;
} ExecRange;
static ExecRange g_app_ranges[MAX_APP_RANGES];
static volatile int g_app_range_count = 0;

static uintptr_t g_libc_exec_start = 0;
static uintptr_t g_libc_exec_end = 0;
static uintptr_t g_linker_exec_start = 0;
static uintptr_t g_linker_exec_end = 0;

static inline int str_eq(const char *a, const char *b) {
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == '\0' && *b == '\0';
}

static volatile unsigned long g_seccomp_apk_hits = 0;
static volatile unsigned long g_plt_apk_hits = 0;
static volatile uintptr_t g_last_apk_pc = 0;
static void *(*g_orig_dlopen)(const char *, int) = NULL;
static void *(*g_orig_android_dlopen_ext)(const char *, int, const android_dlextinfo *) = NULL;
static void *(*g_orig_dlsym)(void *, const char *) = NULL;

static int is_txsp_process(void) {
    static int cached = -1;
    if (cached >= 0) return cached;
    if (strstr(g_orig_apk_path, "com.tencent.qqlive") != NULL) {
        cached = 1;
        return 1;
    }
    int fd = open("/proc/self/cmdline", O_RDONLY);
    if (fd >= 0) {
        char buf[128];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            if (strncmp(buf, "com.tencent.qqlive", 18) == 0) {
                cached = 1;
                return 1;
            }
        }
    }
    cached = 0;
    return 0;
}

#if defined(__aarch64__) || defined(__arm__)
typedef int (*curl_easy_setopt_fn)(void *, int, uintptr_t, uintptr_t);
static curl_easy_setopt_fn g_orig_curl_easy_setopt = NULL;
static volatile int g_tvk_curl_hooked = 0;

static const char *rewrite_txsp_url(const char *url, char *buf, size_t bufsz) {
    if (!url || !buf || bufsz < 128) return NULL;
    const char *p = NULL;
    if (strncmp(url, "https://", 8) == 0) p = url + 8;
    else if (strncmp(url, "http://", 7) == 0) p = url + 7;
    else return NULL;

    static const char *const hosts[] = {
        "vv.video.qq.com/",
        "vv6.video.qq.com/",
        "bkvv.video.qq.com/",
        "bkvv6.video.qq.com/",
        "testvv.video.qq.com/",
        NULL
    };
    for (int i = 0; hosts[i]; i++) {
        size_t hlen = strlen(hosts[i]);
        if (strncmp(p, hosts[i], hlen) == 0) {
            const char *rest = p + hlen;
            snprintf(buf, bufsz, "http://YOUR_RELAY_HOST:8601/_rk/rk_00000000000000000000000000000000/_p/txsp/app/vv/%s", rest);
            return buf;
        }
    }
    return NULL;
}

static int hook_curl_easy_setopt(void *curl, int option, uintptr_t arg, uintptr_t arg2) {
    if (!g_orig_curl_easy_setopt) return 0;
    if (option == 10002 && arg != 0) {
        const char *url = (const char *)arg;
        char buf[4096];
        if (is_txsp_process()) {
            const char *rewritten = rewrite_txsp_url(url, buf, sizeof(buf));
            if (rewritten) {
                LOGI("TVK_CURL_URL rewrite: %s -> %s", url, rewritten);
                return g_orig_curl_easy_setopt(curl, option, (uintptr_t)rewritten, arg2);
            }
        }
    } else if ((option == 181 || option == 182) && arg != 0) {
        arg |= 1;
    }
    return g_orig_curl_easy_setopt(curl, option, arg, arg2);
}

#if defined(__aarch64__)
static void install_curl_inline_hook(void *target, volatile int *hooked_flag, const char *tag) {
    if (!target || *hooked_flag) return;
    uint32_t *insns = (uint32_t *)target;
    LOGI("%s curl_easy_setopt @%p insns=%08x %08x %08x %08x",
         tag, target, insns[0], insns[1], insns[2], insns[3]);
    // 确认无 PC 相对指令的常见序言（TVK 或 libmctocurl.so）
    int ok_tvk = (insns[0] == 0xa9b07bfdU && insns[1] == 0x910003fdU);
    int ok_mcto = (insns[0] == 0xd104c3ffU && insns[1] == 0xa9114ffcU);
    if (!ok_tvk && !ok_mcto) {
        LOGI("%s curl_easy_setopt unexpected prologue, skip", tag);
        *hooked_flag = 1;
        return;
    }
    uint32_t *tramp = (uint32_t *)mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tramp == MAP_FAILED) return;
    tramp[0] = insns[0];
    tramp[1] = insns[1];
    tramp[2] = insns[2];
    tramp[3] = insns[3];
    tramp[4] = 0x58000050U; // LDR x16, #8
    tramp[5] = 0xd61f0200U; // BR x16
    *(uint64_t *)(&tramp[6]) = (uint64_t)((uintptr_t)target + 16);
    __builtin___clear_cache((char *)tramp, (char *)tramp + 32);
    g_orig_curl_easy_setopt = (curl_easy_setopt_fn)tramp;

    long ps = sysconf(_SC_PAGESIZE);
    uintptr_t p_start = ((uintptr_t)target) & ~((uintptr_t)ps - 1);
    uintptr_t p_end = (((uintptr_t)target) + 15) & ~((uintptr_t)ps - 1);
    size_t p_len = (p_end - p_start) + (size_t)ps;
    if (mprotect((void *)p_start, p_len, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
        insns[0] = 0x58000050U; // LDR x16, #8
        insns[1] = 0xd61f0200U; // BR x16
        *(uint64_t *)(&insns[2]) = (uint64_t)(uintptr_t)hook_curl_easy_setopt;
        __builtin___clear_cache((char *)target, (char *)target + 16);
        mprotect((void *)p_start, p_len, PROT_READ | PROT_EXEC);
        *hooked_flag = 1;
        LOGI("%s curl_easy_setopt inline hook installed!", tag);
    } else {
        LOGI("%s curl_easy_setopt mprotect failed", tag);
    }
}
#endif
#endif

static int hook_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    return getaddrinfo(node, service, hints, res);
}

static inline const char *redirect_path_from(const char *path, uintptr_t caller) {
    (void)caller;
    if (!path || !g_orig_apk_path[0] || !g_fake_apk_path[0]) return path;
    if (strcmp(path, g_orig_apk_path) == 0) {
        g_plt_apk_hits++;
        return g_fake_apk_path;
    }
    return path;
}

static inline const char *redirect_path(const char *path) {
    return redirect_path_from(path, 0);
}

static size_t safe_strlen(const char *s) {
    size_t n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

// 伪装 /proc/<pid>/fd/... readlink/readlinkat 返回：若指向 origin_sig.apk 则还原为 base.apk
static long rewrite_readlink_out(char *buf, size_t bufsiz, long rc) {
    if (rc <= 0 || !buf || bufsiz == 0 || !g_orig_apk_path[0] || !g_fake_apk_path[0]) return rc;
    size_t fake_len = safe_strlen(g_fake_apk_path);
    if ((size_t)rc == fake_len) {
        int match = 1;
        for (size_t i = 0; i < fake_len; i++) {
            if (buf[i] != g_fake_apk_path[i]) {
                match = 0;
                break;
            }
        }
        if (match) {
            size_t orig_len = safe_strlen(g_orig_apk_path);
            size_t copy_len = orig_len < bufsiz ? orig_len : bufsiz;
            for (size_t i = 0; i < copy_len; i++) {
                buf[i] = g_orig_apk_path[i];
            }
            return (long)copy_len;
        }
    }
    return rc;
}

#if defined(__aarch64__) || defined(__arm__)
#if defined(__aarch64__)
// 独立白名单内联 syscall 跳板：x0..x5 为参数，x8 为系统调用号，seccomp 对其内部 PC 直接放行
__attribute__((noinline, naked))
static long raw_syscall6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    __asm__ volatile(
        "mov x8, x0\n"
        "mov x0, x1\n"
        "mov x1, x2\n"
        "mov x2, x3\n"
        "mov x3, x4\n"
        "mov x4, x5\n"
        "mov x5, x6\n"
        ".global raw_svc_insn\n"
        "raw_svc_insn:\n"
        "svc #0\n"
        ".global raw_svc_end\n"
        "raw_svc_end:\n"
        "ret\n"
    );
}
#else
// ARM32 EABI 独立白名单内联 syscall 跳板：r7=nr, r0..r5=a0..a5
__attribute__((noinline, naked))
static long raw_syscall6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    __asm__ volatile(
        ".syntax unified\n"
        "push {r4, r5, r7, lr}\n"
        "mov r7, r0\n"
        "mov r0, r1\n"
        "mov r1, r2\n"
        "mov r2, r3\n"
        "ldr r3, [sp, #16]\n"
        "ldr r4, [sp, #20]\n"
        "ldr r5, [sp, #24]\n"
        ".global raw_svc_insn\n"
        "raw_svc_insn:\n"
        "svc #0\n"
        ".global raw_svc_end\n"
        "raw_svc_end:\n"
        "pop {r4, r5, r7, pc}\n"
    );
}
#endif
extern char raw_svc_insn[];
extern char raw_svc_end[];

static KernelSigaction g_kernel_sa = {0};
static int g_kernel_sa_init = 0;

static void sigsys_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    if (!info || !uctx) return;
    int nr = info->si_syscall;
    ucontext_t *uc = (ucontext_t *)uctx;
#if defined(__aarch64__)
    long a0 = (long)uc->uc_mcontext.regs[0];
    long a1 = (long)uc->uc_mcontext.regs[1];
    long a2 = (long)uc->uc_mcontext.regs[2];
    long a3 = (long)uc->uc_mcontext.regs[3];
    long a4 = (long)uc->uc_mcontext.regs[4];
    long a5 = (long)uc->uc_mcontext.regs[5];
    uintptr_t pc = (uintptr_t)uc->uc_mcontext.pc;
#else
    long a0 = (long)uc->uc_mcontext.arm_r0;
    long a1 = (long)uc->uc_mcontext.arm_r1;
    long a2 = (long)uc->uc_mcontext.arm_r2;
    long a3 = (long)uc->uc_mcontext.arm_r3;
    long a4 = (long)uc->uc_mcontext.arm_r4;
    long a5 = (long)uc->uc_mcontext.arm_r5;
    uintptr_t pc = (uintptr_t)uc->uc_mcontext.arm_pc;
#endif

    // 锁定 SIGSYS 处理器不被 CrashSDK/安全模块篡改：若试图写入非 sigsys_handler (a1 != 0)，拦截并返回成功
    if (nr == NR_RT_SIGACTION && (int)a0 == SIGSYS) {
        if (a1 != 0) {
            if (a2 != 0) {
                raw_syscall6(NR_RT_SIGACTION, SIGSYS, 0, a2, a3, 0, 0);
            }
#if defined(__aarch64__)
            uc->uc_mcontext.regs[0] = 0;
#else
            uc->uc_mcontext.arm_r0 = 0;
#endif
            return;
        }
    }

#if defined(__aarch64__)
    if (nr == __NR_openat || nr == __NR_newfstatat || nr == __NR_statx) {
        a0 = (long)(int)a0;
        const char *path = (const char *)a1;
        if (path && g_orig_apk_path[0] && g_fake_apk_path[0] && str_eq(path, g_orig_apk_path)) {
            a1 = (long)g_fake_apk_path;
            g_seccomp_apk_hits++;
            g_last_apk_pc = pc;
        }
    }
    long rc = raw_syscall6(nr, a0, a1, a2, a3, a4, a5);
    if (nr == __NR_readlinkat) {
        rc = rewrite_readlink_out((char *)a2, (size_t)a3, rc);
    }
    uc->uc_mcontext.regs[0] = (uint64_t)rc;
#else
    if (nr == __NR_openat || nr == __NR_fstatat64 || nr == __NR_statx || nr == __NR_faccessat) {
        a0 = (long)(int)a0;
        const char *path = (const char *)a1;
        if (path && g_orig_apk_path[0] && g_fake_apk_path[0] && str_eq(path, g_orig_apk_path)) {
            a1 = (long)g_fake_apk_path;
            g_seccomp_apk_hits++;
            g_last_apk_pc = pc;
        }
    } else if (nr == __NR_open || nr == __NR_stat64 || nr == __NR_lstat64 ||
               nr == __NR_stat || nr == __NR_lstat || nr == __NR_access) {
        const char *path = (const char *)a0;
        if (path && g_orig_apk_path[0] && g_fake_apk_path[0] && str_eq(path, g_orig_apk_path)) {
            a0 = (long)g_fake_apk_path;
            g_seccomp_apk_hits++;
            g_last_apk_pc = pc;
        }
    }
    long rc = raw_syscall6(nr, a0, a1, a2, a3, a4, a5);
    if (nr == __NR_readlinkat) {
        rc = rewrite_readlink_out((char *)a2, (size_t)a3, rc);
    } else if (nr == __NR_readlink) {
        rc = rewrite_readlink_out((char *)a1, (size_t)a2, rc);
    }
    uc->uc_mcontext.arm_r0 = (unsigned long)rc;
#endif
}

static void init_kernel_sa_template(void) {
    if (g_kernel_sa_init) return;
    // 在安装 seccomp 前借 libc/libsigchain 获取当前平台的 sa_restorer/sa_flags，并占位 libsigchain 槽位
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigsys_handler;
    sa.sa_flags = SA_SIGINFO | SA_RESTART | SA_NODEFER;
    sigaction(SIGSYS, &sa, NULL);

    KernelSigaction cur = {0};
    if (raw_syscall6(NR_RT_SIGACTION, SIGSYS, 0, (long)&cur, 8, 0, 0) == 0 && cur.k_sa_flags != 0) {
        g_kernel_sa.k_sa_flags = cur.k_sa_flags;
        g_kernel_sa.k_sa_restorer = cur.k_sa_restorer;
        g_kernel_sa.k_sa_mask = 0;
    } else {
        g_kernel_sa.k_sa_flags = SA_SIGINFO | SA_RESTART | SA_NODEFER;
        g_kernel_sa.k_sa_restorer = NULL;
        g_kernel_sa.k_sa_mask = 0;
    }
    g_kernel_sa.k_sa_handler = (void *)sigsys_handler;
    g_kernel_sa_init = 1;
}

static void ensure_sigsys_handler(void) {
    uint64_t unblk = 1ULL << (SIGSYS - 1);
    raw_syscall6(NR_RT_SIGPROCMASK, 1 /* SIG_UNBLOCK */, (long)&unblk, 0, 8, 0, 0);

    if (!g_kernel_sa_init) {
        init_kernel_sa_template();
    }
    KernelSigaction cur = {0};
    long get_rc = raw_syscall6(NR_RT_SIGACTION, SIGSYS, 0, (long)&cur, 8, 0, 0);
    if (get_rc == 0 && cur.k_sa_handler == (void *)sigsys_handler) {
        return;
    }
    void *prev_h = cur.k_sa_handler;
    // 绕过 ART libsigchain 直接向 Linux 内核注册真实 SIGSYS 处理器，确保 Bugly 改写 libsigchain 也无法抢占
    long set_rc = raw_syscall6(NR_RT_SIGACTION, SIGSYS, (long)&g_kernel_sa, 0, 8, 0, 0);
    KernelSigaction chk = {0};
    long chk_rc = raw_syscall6(NR_RT_SIGACTION, SIGSYS, 0, (long)&chk, 8, 0, 0);
    LOGI("ensure_sigsys_handler: prev=%p get_rc=%ld set_rc=%ld chk_rc=%ld now=%p (self=%p, flags=0x%lx)",
         prev_h, get_rc, set_rc, chk_rc, chk.k_sa_handler, (void *)sigsys_handler, g_kernel_sa.k_sa_flags);
}

static int find_libc_exec_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size; (void)data;
    if (!info->dlpi_name) return 0;
    int is_libc = (strstr(info->dlpi_name, "libc.so") != NULL);
    int is_linker = (!is_libc && strstr(info->dlpi_name, "/linker") != NULL);
    if (!is_libc && !is_linker) return 0;
    uintptr_t base = (uintptr_t)info->dlpi_addr;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type == PT_LOAD && (info->dlpi_phdr[i].p_flags & PF_X)) {
            uintptr_t s = base + info->dlpi_phdr[i].p_vaddr;
            uintptr_t e = s + info->dlpi_phdr[i].p_memsz;
            if (is_libc) {
                if (g_libc_exec_start == 0 || s < g_libc_exec_start) g_libc_exec_start = s;
                if (e > g_libc_exec_end) g_libc_exec_end = e;
            } else {
                if (g_linker_exec_start == 0 || s < g_linker_exec_start) g_linker_exec_start = s;
                if (e > g_linker_exec_end) g_linker_exec_end = e;
            }
        }
    }
    return 0;
}

static void install_seccomp_trap(void) {
    g_libc_exec_start = 0;
    g_libc_exec_end = 0;
    g_linker_exec_start = 0;
    g_linker_exec_end = 0;
    dl_iterate_phdr(find_libc_exec_cb, NULL);
    if (g_libc_exec_start == 0 || g_libc_exec_end <= g_libc_exec_start) {
        LOGI("seccomp-bpf skipped: failed to locate libc.so exec range");
        return;
    }

    uintptr_t insn_pc = (uintptr_t)raw_svc_insn;
    uintptr_t end_pc  = (uintptr_t)raw_svc_end;

    ensure_sigsys_handler();

#if defined(__aarch64__)
    uint32_t insn_lo = (uint32_t)(insn_pc & 0xffffffffULL);
    uint32_t end_lo  = (uint32_t)(end_pc & 0xffffffffULL);
    uint32_t self_hi = (uint32_t)((insn_pc >> 32) & 0xffffffffULL);

    uint32_t libc_s_lo = (uint32_t)(g_libc_exec_start & 0xffffffffULL);
    uint32_t libc_e_lo = (uint32_t)(g_libc_exec_end & 0xffffffffULL);
    uint32_t libc_hi   = (uint32_t)((g_libc_exec_start >> 32) & 0xffffffffULL);

    uint32_t linker_s_lo = g_linker_exec_start ? (uint32_t)(g_linker_exec_start & 0xffffffffULL) : 1U;
    uint32_t linker_e_lo = g_linker_exec_end ? (uint32_t)(g_linker_exec_end & 0xffffffffULL) : 0U;
    uint32_t linker_hi   = g_linker_exec_start ? (uint32_t)((g_linker_exec_start >> 32) & 0xffffffffULL) : 0U;

    struct sock_filter prog_insns[] = {
        /* 0  */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)),
        /* 1  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_rt_sigaction, 0, 3),     // false -> 5
        /* 2  */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[0])),
        /* 3  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SIGSYS, 15, 0),               // true -> 19(raw_svc), false -> 4
        /* 4  */ BPF_JUMP(BPF_JMP | BPF_JA, 20, 0, 0),                             // -> 25(ALLOW)
        /* 5  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat, 3, 0),            // true -> 9
        /* 6  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_newfstatat, 2, 0),        // true -> 9
        /* 7  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_statx, 1, 0),             // true -> 9
        /* 8  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_readlinkat, 0, 16),       // false -> 25(ALLOW)
        /* 9  */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)(offsetof(struct seccomp_data, instruction_pointer) + 4)),
        /* 10 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, libc_hi, 0, 3),               // false -> 14
        /* 11 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, instruction_pointer)),
        /* 12 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, libc_s_lo, 0, 1),             // false -> 14
        /* 13 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, libc_e_lo, 0, 11),            // < end -> 25(ALLOW)
        /* 14 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)(offsetof(struct seccomp_data, instruction_pointer) + 4)),
        /* 15 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, linker_hi, 0, 3),             // false -> 19
        /* 16 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, instruction_pointer)),
        /* 17 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, linker_s_lo, 0, 1),           // false -> 19
        /* 18 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, linker_e_lo, 0, 6),           // < end -> 25(ALLOW)
        /* 19 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)(offsetof(struct seccomp_data, instruction_pointer) + 4)),
        /* 20 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, self_hi, 0, 3),               // false -> 24(TRAP)
        /* 21 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, instruction_pointer)),
        /* 22 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, insn_lo, 0, 1),               // false -> 24(TRAP)
        /* 23 */ BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, end_lo, 0, 1),                // > end -> 24(TRAP), <= end -> 25(ALLOW)
        /* 24 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        /* 25 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
#else
    uint32_t insn_lo = (uint32_t)insn_pc;
    uint32_t end_lo  = (uint32_t)end_pc;
    uint32_t libc_s_lo = (uint32_t)g_libc_exec_start;
    uint32_t libc_e_lo = (uint32_t)g_libc_exec_end;
    uint32_t linker_s_lo = g_linker_exec_start ? (uint32_t)g_linker_exec_start : 1U;
    uint32_t linker_e_lo = g_linker_exec_end ? (uint32_t)g_linker_exec_end : 0U;

    struct sock_filter prog_insns[] = {
        /* 0  */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)),
        /* 1  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NR_RT_SIGACTION, 0, 3),     // false -> 5
        /* 2  */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[0])),
        /* 3  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SIGSYS, 19, 0),               // true -> 23(raw_svc), false -> 4
        /* 4  */ BPF_JUMP(BPF_JMP | BPF_JA, 22, 0, 0),                             // -> 27(ALLOW)
        /* 5  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat, 11, 0),           // true -> 17
        /* 6  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_open, 10, 0),             // -> 17
        /* 7  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fstatat64, 9, 0),         // -> 17
        /* 8  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_stat64, 8, 0),            // -> 17
        /* 9  */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_lstat64, 7, 0),           // -> 17
        /* 10 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_statx, 6, 0),             // -> 17
        /* 11 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_faccessat, 5, 0),         // -> 17
        /* 12 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_access, 4, 0),            // -> 17
        /* 13 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_stat, 3, 0),              // -> 17
        /* 14 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_lstat, 2, 0),             // -> 17
        /* 15 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_readlinkat, 1, 0),        // -> 17
        /* 16 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_readlink, 0, 10),         // false -> 27(ALLOW)
        /* 17 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, instruction_pointer)),
        /* 18 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, libc_s_lo, 0, 1),             // false -> 20
        /* 19 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, libc_e_lo, 0, 7),             // < end -> 27(ALLOW)
        /* 20 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, instruction_pointer)),
        /* 21 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, linker_s_lo, 0, 1),           // false -> 23
        /* 22 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, linker_e_lo, 0, 4),           // < end -> 27(ALLOW)
        /* 23 */ BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, instruction_pointer)),
        /* 24 */ BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, insn_lo, 0, 1),               // false -> 26(TRAP)
        /* 25 */ BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, end_lo, 0, 1),                // > end -> 26(TRAP), <= end -> 27(ALLOW)
        /* 26 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        /* 27 */ BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
#endif
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(prog_insns) / sizeof(prog_insns[0])),
        .filter = prog_insns,
    };

    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    // 优先使用 seccomp(TSYNC) 原子同步到当前进程所有已存在线程（如 MIUI StartupPool / ART 守护线程），防止子线程绕过保护篡改 SIGSYS
    long tsync_rc = raw_syscall6(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, (long)&prog, 0, 0, 0);
    if (tsync_rc == 0) {
        long fd = raw_syscall6(__NR_openat, AT_FDCWD, (long)"/dev/null", O_RDONLY, 0, 0, 0);
        if (fd >= 0) close((int)fd);
        LOGI("seccomp-bpf active (tsync=1, test_fd=%ld)", fd);
    } else if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0) {
        long fd = raw_syscall6(__NR_openat, AT_FDCWD, (long)"/dev/null", O_RDONLY, 0, 0, 0);
        if (fd >= 0) close((int)fd);
        LOGI("seccomp-bpf active (tsync=0 rc=%ld, test_fd=%ld)", tsync_rc, fd);
    } else {
        LOGI("seccomp-bpf install skipped/unsupported by policy (tsync_rc=%ld)", tsync_rc);
    }
}
#endif

static FILE *hook_fopen(const char *path, const char *mode) {
    return fopen(redirect_path_from(path, (uintptr_t)__builtin_return_address(0)), mode);
}

static int hook_open(const char *path, int flags, ...) {
    const char *p = redirect_path_from(path, (uintptr_t)__builtin_return_address(0));
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
        return open(p, flags, mode);
    }
    return open(p, flags);
}

static int hook_openat(int dirfd, const char *path, int flags, ...) {
    const char *p = redirect_path_from(path, (uintptr_t)__builtin_return_address(0));
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
        return openat(dirfd, p, flags, mode);
    }
    return openat(dirfd, p, flags);
}

static int hook___open_2(const char *path, int flags) {
    return open(redirect_path_from(path, (uintptr_t)__builtin_return_address(0)), flags);
}

static int hook___openat_2(int dirfd, const char *path, int flags) {
    return openat(dirfd, redirect_path_from(path, (uintptr_t)__builtin_return_address(0)), flags);
}

static int hook_stat(const char *path, struct stat *buf) {
    return stat(redirect_path_from(path, (uintptr_t)__builtin_return_address(0)), buf);
}

static int hook_lstat(const char *path, struct stat *buf) {
    return lstat(redirect_path_from(path, (uintptr_t)__builtin_return_address(0)), buf);
}

static int hook_fstatat(int dirfd, const char *path, struct stat *buf, int flags) {
    return fstatat(dirfd, redirect_path_from(path, (uintptr_t)__builtin_return_address(0)), buf, flags);
}

#if !defined(__LP64__)
static int hook_stat64(const char *path, struct stat64 *buf) {
    return stat64(redirect_path_from(path, (uintptr_t)__builtin_return_address(0)), buf);
}

static int hook_lstat64(const char *path, struct stat64 *buf) {
    return lstat64(redirect_path_from(path, (uintptr_t)__builtin_return_address(0)), buf);
}

static int hook_fstatat64(int dirfd, const char *path, struct stat64 *buf, int flags) {
    return fstatat64(dirfd, redirect_path_from(path, (uintptr_t)__builtin_return_address(0)), buf, flags);
}
#endif

static int hook_access(const char *path, int mode) {
    return access(redirect_path_from(path, (uintptr_t)__builtin_return_address(0)), mode);
}

static int hook_faccessat(int dirfd, const char *path, int mode, int flags) {
    return faccessat(dirfd, redirect_path_from(path, (uintptr_t)__builtin_return_address(0)), mode, flags);
}

static ssize_t hook_readlink(const char *path, char *buf, size_t bufsiz) {
    ssize_t rc = readlink(path, buf, bufsiz);
    return (ssize_t)rewrite_readlink_out(buf, bufsiz, (long)rc);
}

static ssize_t hook_readlinkat(int dirfd, const char *path, char *buf, size_t bufsiz) {
    ssize_t rc = readlinkat(dirfd, path, buf, bufsiz);
    return (ssize_t)rewrite_readlink_out(buf, bufsiz, (long)rc);
}

static void *lookup_replacement(const char *sym_name);

static void patch_all_app_sos(void);

extern void *android_dlopen_ext(const char *filename, int flag, const android_dlextinfo *extinfo) __attribute__((weak));

static void *hook_dlopen(const char *filename, int flag) {
    void *ret = g_orig_dlopen ? g_orig_dlopen(filename, flag) : dlopen(filename, flag);
    if (ret) patch_all_app_sos();
    return ret;
}

static void *hook_android_dlopen_ext(const char *filename, int flag, const android_dlextinfo *extinfo) {
    void *ret = g_orig_android_dlopen_ext ? g_orig_android_dlopen_ext(filename, flag, extinfo)
                                          : (android_dlopen_ext ? android_dlopen_ext(filename, flag, extinfo) : dlopen(filename, flag));
    if (ret) patch_all_app_sos();
    return ret;
}

static int hook_sigaction(int signum, const struct sigaction *act, struct sigaction *oldact) {
    if (signum == SIGSYS && act != NULL) {
#if defined(__aarch64__) || defined(__arm__)
        if (act->sa_sigaction != sigsys_handler) {
            if (oldact) memset(oldact, 0, sizeof(*oldact));
            return 0;
        }
#endif
    }
    return sigaction(signum, act, oldact);
}

static sighandler_t hook_signal(int signum, sighandler_t handler) {
#if defined(__aarch64__) || defined(__arm__)
    if (signum == SIGSYS && handler != (sighandler_t)(uintptr_t)sigsys_handler) {
        return (sighandler_t)(uintptr_t)sigsys_handler;
    }
#endif
    return signal(signum, handler);
}

static int hook_sigprocmask(int how, const sigset_t *set, sigset_t *oldset) {
    if (set && (how == SIG_BLOCK || how == SIG_SETMASK) && sigismember(set, SIGSYS)) {
        sigset_t clean = *set;
        sigdelset(&clean, SIGSYS);
        return sigprocmask(how, &clean, oldset);
    }
    return sigprocmask(how, set, oldset);
}

static int hook_pthread_sigmask(int how, const sigset_t *set, sigset_t *oldset) {
    if (set && (how == SIG_BLOCK || how == SIG_SETMASK) && sigismember(set, SIGSYS)) {
        sigset_t clean = *set;
        sigdelset(&clean, SIGSYS);
        return pthread_sigmask(how, &clean, oldset);
    }
    return pthread_sigmask(how, set, oldset);
}

static void *hook_dlsym(void *handle, const char *symbol) {
    void *res = g_orig_dlsym ? g_orig_dlsym(handle, symbol) : dlsym(handle, symbol);
    if (symbol) {
        if (strcmp(symbol, "dlopen") == 0 && res && !g_orig_dlopen) g_orig_dlopen = res;
        if (strcmp(symbol, "android_dlopen_ext") == 0 && res && !g_orig_android_dlopen_ext) g_orig_android_dlopen_ext = res;
        void *repl = lookup_replacement(symbol);
        if (repl) {
            return repl;
        }
    }
    return res;
}

static void *lookup_replacement(const char *sym_name) {
    if (!sym_name) return NULL;
    if (strcmp(sym_name, "fopen") == 0 || strcmp(sym_name, "fopen64") == 0) return (void *)hook_fopen;
    if (strcmp(sym_name, "open") == 0 || strcmp(sym_name, "open64") == 0) return (void *)hook_open;
    if (strcmp(sym_name, "openat") == 0 || strcmp(sym_name, "openat64") == 0) return (void *)hook_openat;
    if (strcmp(sym_name, "__open_2") == 0) return (void *)hook___open_2;
    if (strcmp(sym_name, "__openat_2") == 0) return (void *)hook___openat_2;
#if defined(__LP64__)
    if (strcmp(sym_name, "stat") == 0 || strcmp(sym_name, "stat64") == 0) return (void *)hook_stat;
    if (strcmp(sym_name, "lstat") == 0 || strcmp(sym_name, "lstat64") == 0) return (void *)hook_lstat;
    if (strcmp(sym_name, "fstatat") == 0 || strcmp(sym_name, "fstatat64") == 0) return (void *)hook_fstatat;
#else
    if (strcmp(sym_name, "stat") == 0) return (void *)hook_stat;
    if (strcmp(sym_name, "stat64") == 0) return (void *)hook_stat64;
    if (strcmp(sym_name, "lstat") == 0) return (void *)hook_lstat;
    if (strcmp(sym_name, "lstat64") == 0) return (void *)hook_lstat64;
    if (strcmp(sym_name, "fstatat") == 0) return (void *)hook_fstatat;
    if (strcmp(sym_name, "fstatat64") == 0) return (void *)hook_fstatat64;
#endif
    if (strcmp(sym_name, "access") == 0) return (void *)hook_access;
    if (strcmp(sym_name, "faccessat") == 0) return (void *)hook_faccessat;
    if (strcmp(sym_name, "readlink") == 0) return (void *)hook_readlink;
    if (strcmp(sym_name, "readlinkat") == 0) return (void *)hook_readlinkat;
    if (strcmp(sym_name, "dlopen") == 0) return (void *)hook_dlopen;
    if (strcmp(sym_name, "android_dlopen_ext") == 0) return (void *)hook_android_dlopen_ext;
    if (strcmp(sym_name, "dlsym") == 0) return (void *)hook_dlsym;
    if (strcmp(sym_name, "sigaction") == 0 || strcmp(sym_name, "sigaction64") == 0 || strcmp(sym_name, "__sigaction") == 0) return (void *)hook_sigaction;
    if (strcmp(sym_name, "signal") == 0 || strcmp(sym_name, "bsd_signal") == 0) return (void *)hook_signal;
    if (strcmp(sym_name, "sigprocmask") == 0 || strcmp(sym_name, "sigprocmask64") == 0) return (void *)hook_sigprocmask;
    if (strcmp(sym_name, "pthread_sigmask") == 0) return (void *)hook_pthread_sigmask;
    if (is_txsp_process() && strcmp(sym_name, "getaddrinfo") == 0) return (void *)hook_getaddrinfo;
    return NULL;
}

static void replace_got_entry(void **slot, void *replacement) {
    if (!slot || !replacement || *slot == replacement) return;
    long page_size = sysconf(_SC_PAGESIZE);
    uintptr_t page_start = ((uintptr_t)slot) & ~((uintptr_t)page_size - 1);
    if (mprotect((void *)page_start, (size_t)page_size, PROT_READ | PROT_WRITE) == 0) {
        *slot = replacement;
        __builtin___clear_cache((char *)slot, (char *)slot + sizeof(void *));
    }
}

static int is_app_so(const char *name) {
    if (!name || !name[0]) return 0;
    if (strstr(name, "libsigkiller.so")) return 0;
    if (strstr(name, "/data/app/") || strstr(name, "/data/user/") || strstr(name, "/data/data/")) {
        return 1;
    }
    return 0;
}

static void record_app_exec_range(uintptr_t start, uintptr_t end) {
    int n = g_app_range_count;
    for (int i = 0; i < n; i++) {
        if (g_app_ranges[i].start == start && g_app_ranges[i].end == end) return;
    }
    if (n < MAX_APP_RANGES) {
        g_app_ranges[n].start = start;
        g_app_ranges[n].end = end;
        __sync_synchronize();
        g_app_range_count = n + 1;
    }
}

static int phdr_callback(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    (void)data;
    int app_so = is_app_so(info->dlpi_name);
    int sys_zip_so = (!app_so && info->dlpi_name &&
                      (strstr(info->dlpi_name, "libopenjdk.so") != NULL ||
                       strstr(info->dlpi_name, "libziparchive.so") != NULL ||
                       strstr(info->dlpi_name, "libjavacore.so") != NULL));
    int dlopen_only = (!app_so && !sys_zip_so && info->dlpi_name && strstr(info->dlpi_name, "libnativeloader.so") != NULL);
    if (!app_so && !sys_zip_so && !dlopen_only) return 0;

    uintptr_t base = (uintptr_t)info->dlpi_addr;
    const ElfW_Dyn *dyn = NULL;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        if (app_so && info->dlpi_phdr[i].p_type == PT_LOAD && (info->dlpi_phdr[i].p_flags & PF_X)) {
            uintptr_t s = base + info->dlpi_phdr[i].p_vaddr;
            uintptr_t e = s + info->dlpi_phdr[i].p_memsz;
            record_app_exec_range(s, e);
        }
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dyn = (const ElfW_Dyn *)(base + info->dlpi_phdr[i].p_vaddr);
        }
    }
    if (!dyn) return 0;

    const char *strtab = NULL;
    const ElfW_Sym *symtab = NULL;
    uintptr_t jmprel = 0;
    size_t pltrelsz = 0;
    uintptr_t reltab = 0;
    size_t relsz = 0;
    const uint32_t *hash_tab = NULL;

    for (const ElfW_Dyn *d = dyn; d->d_tag != DT_NULL; d++) {
        switch (d->d_tag) {
            case DT_STRTAB: strtab = (const char *)(base + d->d_un.d_ptr); break;
            case DT_SYMTAB: symtab = (const ElfW_Sym *)(base + d->d_un.d_ptr); break;
            case DT_HASH: hash_tab = (const uint32_t *)(base + d->d_un.d_ptr); break;
            case DT_JMPREL: jmprel = base + d->d_un.d_ptr; break;
            case DT_PLTRELSZ: pltrelsz = (size_t)d->d_un.d_val; break;
#if defined(__LP64__)
            case DT_RELA: reltab = base + d->d_un.d_ptr; break;
            case DT_RELASZ: relsz = (size_t)d->d_un.d_val; break;
#else
            case DT_REL: reltab = base + d->d_un.d_ptr; break;
            case DT_RELSZ: relsz = (size_t)d->d_un.d_val; break;
#endif
        }
    }
    if (!strtab || !symtab) return 0;
    (void)hash_tab;

#if defined(__aarch64__)
    if (app_so && info->dlpi_name &&
        (!g_tvk_curl_hooked && is_txsp_process() && strstr(info->dlpi_name, "libtvkplayer.so") != NULL)) {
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
            install_curl_inline_hook(target, &g_tvk_curl_hooked, "TVK");
        }
    }
#endif

#if defined(__LP64__)
    if (jmprel && pltrelsz) {
        const Elf64_Rela *rels = (const Elf64_Rela *)jmprel;
        size_t cnt = pltrelsz / sizeof(Elf64_Rela);
        for (size_t i = 0; i < cnt; i++) {
            uint32_t rtype = (uint32_t)ELF_R_TYPE(rels[i].r_info);
            if (rtype != R_JUMP_SLOT && rtype != R_GLOB_DAT) continue;
            uint32_t sym_idx = (uint32_t)ELF_R_SYM(rels[i].r_info);
            const char *sname = strtab + symtab[sym_idx].st_name;
            if (dlopen_only && strcmp(sname, "dlopen") != 0 && strcmp(sname, "android_dlopen_ext") != 0) continue;
            void *repl = lookup_replacement(sname);
            if (repl) {
                void **slot = (void **)(base + rels[i].r_offset);
                if (*slot != repl) {
                    if (strcmp(sname, "dlopen") == 0 && !g_orig_dlopen) g_orig_dlopen = *slot;
                    if (strcmp(sname, "android_dlopen_ext") == 0 && !g_orig_android_dlopen_ext) g_orig_android_dlopen_ext = *slot;
                    if (strcmp(sname, "dlsym") == 0 && !g_orig_dlsym) g_orig_dlsym = *slot;
                    if (strcmp(sname, "curl_easy_setopt") == 0 && !g_orig_curl_easy_setopt) g_orig_curl_easy_setopt = (curl_easy_setopt_fn)*slot;
                    replace_got_entry(slot, repl);
                }
            }
        }
    }
    if (reltab && relsz) {
        const Elf64_Rela *rels = (const Elf64_Rela *)reltab;
        size_t cnt = relsz / sizeof(Elf64_Rela);
        for (size_t i = 0; i < cnt; i++) {
            uint32_t rtype = (uint32_t)ELF_R_TYPE(rels[i].r_info);
            if (rtype != R_GLOB_DAT) continue;
            uint32_t sym_idx = (uint32_t)ELF_R_SYM(rels[i].r_info);
            const char *sname = strtab + symtab[sym_idx].st_name;
            if (dlopen_only && strcmp(sname, "dlopen") != 0 && strcmp(sname, "android_dlopen_ext") != 0) continue;
            void *repl = lookup_replacement(sname);
            if (repl) {
                void **slot = (void **)(base + rels[i].r_offset);
                if (*slot != repl) {
                    if (strcmp(sname, "dlopen") == 0 && !g_orig_dlopen) g_orig_dlopen = *slot;
                    if (strcmp(sname, "android_dlopen_ext") == 0 && !g_orig_android_dlopen_ext) g_orig_android_dlopen_ext = *slot;
                    if (strcmp(sname, "dlsym") == 0 && !g_orig_dlsym) g_orig_dlsym = *slot;
                    if (strcmp(sname, "curl_easy_setopt") == 0 && !g_orig_curl_easy_setopt) g_orig_curl_easy_setopt = (curl_easy_setopt_fn)*slot;
                    replace_got_entry(slot, repl);
                }
            }
        }
    }
#else
    if (jmprel && pltrelsz) {
        const Elf32_Rel *rels = (const Elf32_Rel *)jmprel;
        size_t cnt = pltrelsz / sizeof(Elf32_Rel);
        for (size_t i = 0; i < cnt; i++) {
            uint32_t rtype = (uint32_t)ELF_R_TYPE(rels[i].r_info);
            if (rtype != R_JUMP_SLOT && rtype != R_GLOB_DAT) continue;
            uint32_t sym_idx = (uint32_t)ELF_R_SYM(rels[i].r_info);
            const char *sname = strtab + symtab[sym_idx].st_name;
            if (dlopen_only && strcmp(sname, "dlopen") != 0 && strcmp(sname, "android_dlopen_ext") != 0) continue;
            void *repl = lookup_replacement(sname);
            if (repl) {
                void **slot = (void **)(base + rels[i].r_offset);
                if (*slot != repl) {
                    if (strcmp(sname, "dlopen") == 0 && !g_orig_dlopen) g_orig_dlopen = *slot;
                    if (strcmp(sname, "android_dlopen_ext") == 0 && !g_orig_android_dlopen_ext) g_orig_android_dlopen_ext = *slot;
                    if (strcmp(sname, "dlsym") == 0 && !g_orig_dlsym) g_orig_dlsym = *slot;
#if defined(__arm__)
                    if (strcmp(sname, "curl_easy_setopt") == 0 && !g_orig_curl_easy_setopt) g_orig_curl_easy_setopt = (curl_easy_setopt_fn)*slot;
#endif
                    replace_got_entry(slot, repl);
                }
            }
        }
    }
    if (reltab && relsz) {
        const Elf32_Rel *rels = (const Elf32_Rel *)reltab;
        size_t cnt = relsz / sizeof(Elf32_Rel);
        for (size_t i = 0; i < cnt; i++) {
            uint32_t rtype = (uint32_t)ELF_R_TYPE(rels[i].r_info);
            if (rtype != R_GLOB_DAT) continue;
            uint32_t sym_idx = (uint32_t)ELF_R_SYM(rels[i].r_info);
            const char *sname = strtab + symtab[sym_idx].st_name;
            if (dlopen_only && strcmp(sname, "dlopen") != 0 && strcmp(sname, "android_dlopen_ext") != 0) continue;
            void *repl = lookup_replacement(sname);
            if (repl) {
                void **slot = (void **)(base + rels[i].r_offset);
                if (*slot != repl) {
                    if (strcmp(sname, "dlopen") == 0 && !g_orig_dlopen) g_orig_dlopen = *slot;
                    if (strcmp(sname, "android_dlopen_ext") == 0 && !g_orig_android_dlopen_ext) g_orig_android_dlopen_ext = *slot;
                    if (strcmp(sname, "dlsym") == 0 && !g_orig_dlsym) g_orig_dlsym = *slot;
#if defined(__arm__)
                    if (strcmp(sname, "curl_easy_setopt") == 0 && !g_orig_curl_easy_setopt) g_orig_curl_easy_setopt = (curl_easy_setopt_fn)*slot;
#endif
                    replace_got_entry(slot, repl);
                }
            }
        }
    }
#endif
    return 0;
}

static void patch_all_app_sos(void) {
    pthread_mutex_lock(&g_lock);
    dl_iterate_phdr(phdr_callback, NULL);
    pthread_mutex_unlock(&g_lock);
}

static void *watcher_thread(void *arg) {
    (void)arg;
    for (int i = 0; i < 75; i++) {
        usleep(200000);
        patch_all_app_sos();
#ifdef SIGKILLER_ENABLE_SECCOMP
#if defined(__aarch64__) || defined(__arm__)
        ensure_sigsys_handler();
#endif
#endif
    }
    while (1) {
        sleep(2);
        patch_all_app_sos();
#ifdef SIGKILLER_ENABLE_SECCOMP
#if defined(__aarch64__) || defined(__arm__)
        ensure_sigsys_handler();
#endif
#endif
    }
    return NULL;
}

static int g_pm_cache_bypassed = 0;

static void clear_pending_jni_exc(JNIEnv *env) {
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
    }
}

/* 在无 App Java 栈帧的纯 Native 线程执行，规避 Hidden API 调用域限制，
 * 关闭进程级 PackageInfo 缓存并放开后续反射权限。 */
static void *bypass_pm_cache_thread(void *arg) {
    JavaVM *vm = (JavaVM *)arg;
    if (!vm) return NULL;
    JNIEnv *env = NULL;
    int attached = 0;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
        if ((*vm)->AttachCurrentThread(vm, &env, NULL) != JNI_OK || !env) {
            return NULL;
        }
        attached = 1;
    }

    jclass pmCls = (*env)->FindClass(env, "android/content/pm/PackageManager");
    clear_pending_jni_exc(env);
    if (pmCls) {
        jmethodID midDis = (*env)->GetStaticMethodID(env, pmCls, "disablePackageInfoCache", "()V");
        clear_pending_jni_exc(env);
        if (midDis) {
            (*env)->CallStaticVoidMethod(env, pmCls, midDis);
            clear_pending_jni_exc(env);
        }
        (*env)->DeleteLocalRef(env, pmCls);
    }

    jclass vmCls = (*env)->FindClass(env, "dalvik/system/VMRuntime");
    clear_pending_jni_exc(env);
    if (vmCls) {
        jmethodID midGetRt = (*env)->GetStaticMethodID(env, vmCls, "getRuntime", "()Ldalvik/system/VMRuntime;");
        clear_pending_jni_exc(env);
        jmethodID midSetEx = (*env)->GetMethodID(env, vmCls, "setHiddenApiExemptions", "([Ljava/lang/String;)V");
        clear_pending_jni_exc(env);
        jclass strCls = (*env)->FindClass(env, "java/lang/String");
        clear_pending_jni_exc(env);
        if (midGetRt && midSetEx && strCls) {
            jobject rt = (*env)->CallStaticObjectMethod(env, vmCls, midGetRt);
            clear_pending_jni_exc(env);
            jstring prefix = (*env)->NewStringUTF(env, "L");
            clear_pending_jni_exc(env);
            jobjectArray arr = prefix ? (*env)->NewObjectArray(env, 1, strCls, prefix) : NULL;
            clear_pending_jni_exc(env);
            if (rt && arr) {
                (*env)->CallVoidMethod(env, rt, midSetEx, arr);
                clear_pending_jni_exc(env);
            }
            if (prefix) (*env)->DeleteLocalRef(env, prefix);
            if (arr) (*env)->DeleteLocalRef(env, arr);
            if (rt) (*env)->DeleteLocalRef(env, rt);
        }
        if (strCls) (*env)->DeleteLocalRef(env, strCls);
        (*env)->DeleteLocalRef(env, vmCls);
    }

    if (attached) {
        (*vm)->DetachCurrentThread(vm);
    }
    return NULL;
}

static void bypass_pm_cache_and_hidden_api(JNIEnv *env) {
    if (g_pm_cache_bypassed) return;
    g_pm_cache_bypassed = 1;
    JavaVM *vm = NULL;
    if ((*env)->GetJavaVM(env, &vm) == JNI_OK && vm) {
        pthread_t tid;
        if (pthread_create(&tid, NULL, bypass_pm_cache_thread, vm) == 0) {
            pthread_join(tid, NULL);
        }
    }
}

JNIEXPORT void JNICALL
Java_com_relay_sig_SigKiller_nativeInit(JNIEnv *env, jclass clazz, jstring origPath, jstring fakePath) {
    (void)clazz;
    if (!g_orig_dlsym) g_orig_dlsym = dlsym;
    if (!g_orig_dlopen) g_orig_dlopen = dlopen;
    if (!g_orig_android_dlopen_ext && android_dlopen_ext) g_orig_android_dlopen_ext = android_dlopen_ext;
    bypass_pm_cache_and_hidden_api(env);
    if (!origPath || !fakePath) return;
    const char *op = (*env)->GetStringUTFChars(env, origPath, NULL);
    const char *fp = (*env)->GetStringUTFChars(env, fakePath, NULL);
    if (op && fp) {
        strncpy(g_orig_apk_path, op, sizeof(g_orig_apk_path) - 1);
        strncpy(g_fake_apk_path, fp, sizeof(g_fake_apk_path) - 1);
        LOGI("nativeInit: redirect %s -> %s", g_orig_apk_path, g_fake_apk_path);
        patch_all_app_sos();
#ifdef SIGKILLER_ENABLE_SECCOMP
#if defined(__aarch64__) || defined(__arm__)
        install_seccomp_trap();
#endif
#endif
        if (!g_watcher_started) {
            g_watcher_started = 1;
            pthread_t tid;
            if (pthread_create(&tid, NULL, watcher_thread, NULL) == 0) {
                pthread_detach(tid);
            }
        }
    }
    if (op) (*env)->ReleaseStringUTFChars(env, origPath, op);
    if (fp) (*env)->ReleaseStringUTFChars(env, fakePath, fp);
}

JNIEXPORT void JNICALL
Java_com_relay_sig_SigKiller_nativeRefresh(JNIEnv *env, jclass clazz) {
    (void)env;
    (void)clazz;
    if (pthread_mutex_trylock(&g_lock) != 0) return;
    dl_iterate_phdr(phdr_callback, NULL);
    pthread_mutex_unlock(&g_lock);
}
