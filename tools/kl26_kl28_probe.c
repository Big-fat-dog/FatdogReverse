/**
 * kl26_kl28_probe.c — KL26/27/28 注入痕迹信号探针（真机）
 *
 * 直接 include app/jni/fuso_probe.h，验证逻辑与关卡代码永久一致，
 * 不会出现「脚本过了但源码改了」的漂移。
 *
 * 重点验证 fuso_read_code 的第三通道（mprotect 临时放开 --xp 段）：
 *   Android 10 上 open("/proc/self/mem") 返回 EACCES、process_vm_readv
 *   返回 EFAULT，只有 mprotect 通道能读到 libc 的 --xp 代码段。
 *
 * 构建（NDK）：
 *   aarch64-linux-android21-clang -O1 -o kl_probe kl26_kl28_probe.c -ldl
 * 运行：
 *   adb push kl_probe /data/local/tmp/ && adb shell chmod 755 /data/local/tmp/kl_probe
 *   adb shell /data/local/tmp/kl_probe
 * 期望（干净环境）：
 *   六路信号全 0；read_code(open) 读出字节且与磁盘完全一致
 */
#include <stdio.h>
#include <string.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <unistd.h>

#include "../app/jni/fuso_probe.h"

static void probe_read_channel(void) {
    /* 先确认第一通道在「当前 SELinux 域」是否可用：
       app(untrusted_app) 上实测 -1/EACCES，这也是旧实现失效的根因 */
    int mfd = open("/proc/self/mem", O_RDONLY);
    printf("CHANNEL /proc/self/mem fd=%d\n", mfd);
    if (mfd >= 0) close(mfd);

    void *sym = dlsym(RTLD_DEFAULT, "open");
    if (!sym) { printf("CHANNEL dlsym(open)=NULL\n"); return; }

    Dl_info di;
    memset(&di, 0, sizeof(di));
    if (!dladdr(sym, &di) || !di.dli_fname) { printf("CHANNEL dladdr failed\n"); return; }
    printf("CHANNEL lib=%s base=%p sym=%p\n", di.dli_fname, di.dli_fbase, sym);

    char perms[8] = {0};
    uintptr_t s = 0, e = 0;
    if (fuso_vma_of((uintptr_t)sym, 16, &s, &e, perms, sizeof(perms)))
        printf("CHANNEL vma=[%lx,%lx) perms=%s\n", (unsigned long)s, (unsigned long)e, perms);
    else
        printf("CHANNEL vma lookup failed\n");

    unsigned char mem[16], disk[16];
    memset(mem, 0, sizeof(mem));
    memset(disk, 0, sizeof(disk));

    int ok_exec = fuso_read_exec_only(sym, mem, 16);
    printf("CHANNEL read_exec_only = %d  mem=%02x %02x %02x %02x %02x %02x %02x %02x\n",
           ok_exec, mem[0], mem[1], mem[2], mem[3], mem[4], mem[5], mem[6], mem[7]);

    int ok_full = fuso_read_code(sym, mem, 16);
    printf("CHANNEL read_code      = %d\n", ok_full);

    int fd = open(di.dli_fname, O_RDONLY);
    if (fd < 0) { printf("CHANNEL disk open failed\n"); return; }
    unsigned char eh[64];
    int is64 = 0;
    uint64_t rel = (uint64_t)(uintptr_t)sym - (uint64_t)(uintptr_t)di.dli_fbase;
    if (fuso_read_ehdr(fd, eh, &is64)) {
        if (fuso_read_disk_rel(fd, eh, is64, rel, disk, 16)) {
            int diff = 0;
            for (int i = 0; i < 16; i++) if (mem[i] != disk[i]) diff++;
            printf("CHANNEL rel=0x%llx disk=%02x %02x %02x %02x  mem/disk 差异=%d\n",
                   (unsigned long long)rel, disk[0], disk[1], disk[2], disk[3], diff);
        } else {
            printf("CHANNEL disk rel read failed\n");
        }
    }
    close(fd);

    /* 读回后，--xp 段必须恢复原状（再次直读应当失败） */
    printf("CHANNEL restore check: perms now ");
    if (fuso_vma_of((uintptr_t)sym, 16, &s, &e, perms, sizeof(perms)))
        printf("%s\n", perms);
    else
        printf("?\n");
}

/* 等价复现 ⑦ fuso_libc_scan，输出「可比对窗口数 / 不一致数」，
   用来区分「这一路读不到（ok==0 恒 0）」与「读到了但无差异」 */
static void probe_scan_windows(void) {
    struct fuso_lib lib;
    if (!fuso_find_libc(&lib)) { printf("SCAN libc not found\n"); return; }
    int fd = open(lib.path, O_RDONLY);
    if (fd < 0) { printf("SCAN disk open failed\n"); return; }

    unsigned char eh[64];
    int is64 = 0;
    if (!fuso_read_ehdr(fd, eh, &is64)) { close(fd); printf("SCAN ehdr failed\n"); return; }

    uint64_t tv = 0, ts = 0;
    if (!fuso_libc_text(fd, eh, is64, &tv, &ts)) { close(fd); printf("SCAN no text\n"); return; }

    uint64_t span = ts - FUSO_SCAN_LEN;
    uint64_t step = span / (uint64_t)(FUSO_SCAN_WIN + 1);
    int ok = 0, bad = 0, unread = 0, diff_total = 0;

    for (int k = 1; k <= FUSO_SCAN_WIN; k++) {
        unsigned char mem_w[FUSO_SCAN_LEN], disk_w[FUSO_SCAN_LEN];
        uint64_t rel = tv + step * (uint64_t)k;
        if (!fuso_read_disk_rel(fd, eh, is64, rel, disk_w, FUSO_SCAN_LEN)) { unread++; continue; }
        const void *mem = (const void *)(uintptr_t)(lib.base + rel);
        if (!fuso_read_code(mem, mem_w, FUSO_SCAN_LEN)) { unread++; continue; }
        ok++;
        int diff = 0;
        for (int i = 0; i < FUSO_SCAN_LEN; i++) if (mem_w[i] != disk_w[i]) diff++;
        if (diff) { bad++; diff_total += diff; }
    }
    close(fd);
    printf("SCAN windows: 可比对=%d/%d  不一致=%d(共%d字节)  读不到=%d\n",
           ok, FUSO_SCAN_WIN, bad, diff_total, unread);
}

/* 逐函数复现 ⑥ fuso_libc_prologue 的可比对性：修复后应 5/5 全部可读 */
static void probe_prologue_funcs(void) {
    static const char *FUNCS[] = {
        "open", "openat", "read", "connect", "clock_gettime",
        "__open_2", "__openat_2", NULL
    };
    int readable = 0, total = 0;
    for (int i = 0; FUNCS[i]; i++) {
        void *sym = dlsym(RTLD_DEFAULT, FUNCS[i]);
        if (!sym) { printf("PROLOGUE %-14s NOT EXPORTED\n", FUNCS[i]); continue; }
        Dl_info di;
        memset(&di, 0, sizeof(di));
        if (!dladdr(sym, &di) || !di.dli_fname || !strstr(di.dli_fname, "libc.so")) continue;
        total++;
        unsigned char mem[16];
        int ok = fuso_read_code(sym, mem, 16);
        if (ok) readable++;
        printf("PROLOGUE %-14s read=%d bytes=%02x %02x %02x %02x\n",
               FUNCS[i], ok, mem[0], mem[1], mem[2], mem[3]);
    }
    printf("PROLOGUE 可读 %d/%d（修复前 app 域只有恰好落在可读段的那个能读）\n",
           readable, total);
}

int main(void) {
    printf("=== KL26/27/28 注入痕迹信号探针 ===\n");
    printf("KL smaps_dirty   = %d\n", fuso_smaps_dirty());
    printf("KL anon_exec     = %d\n", fuso_anon_exec());
    printf("KL trampoline    = %d\n", fuso_trampoline());
    printf("KL libc_prologue = %d\n", fuso_libc_prologue());
    printf("KL libc_scan     = %d\n", fuso_libc_scan());
    printf("KL libc_got      = %d\n", fuso_libc_got());
    probe_read_channel();
    probe_scan_windows();
    probe_prologue_funcs();
    fflush(stdout);
    return 0;
}
