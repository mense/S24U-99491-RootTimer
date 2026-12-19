#ifndef __KSU_H_SELINUX_HIDE_RKP
#define __KSU_H_SELINUX_HIDE_RKP

/* Samsung RKP (EL2) rejects every function-slot write in rodata, including the
 * branch-patch route. This backend borrows diabl0w/jailbreak-compat's approach:
 * register kprobes on the *original functions* and redirect execution through
 * instruction_pointer_set(), so no function pointer slot is ever modified.
 *
 * Guarded by CONFIG_KRETPROBES && __aarch64__; on other targets the enable()
 * path keeps using the ordinary slot patching.
 */

#include <linux/types.h>

struct file;
struct inode;

typedef ssize_t (*sel_hide_write_fn)(struct file *, char *, size_t);
typedef int (*sel_hide_open_fn)(struct inode *, struct file *);
typedef int (*sel_hide_setprocattr_fn)(const char *, void *, size_t);

int selinux_hide_rkp_init(sel_hide_write_fn orig_ctx, sel_hide_write_fn my_ctx,
                          sel_hide_write_fn orig_acc, sel_hide_write_fn my_acc,
                          sel_hide_setprocattr_fn orig_spa, sel_hide_setprocattr_fn my_spa);
void selinux_hide_rkp_exit(void);
int selinux_hide_rkp_hook_status_open(sel_hide_open_fn orig, sel_hide_open_fn my);
void selinux_hide_rkp_unhook_status_open(void);

#endif /* __KSU_H_SELINUX_HIDE_RKP */
