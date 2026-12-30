/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Older names of the helpers KernelSU uses, for Linux 4.19. Kbuild includes
 * this file in every object on such kernels.
 */
#ifndef __KSU_H_LEGACY
#define __KSU_H_LEGACY

#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 19, 0) || LINUX_VERSION_CODE >= KERNEL_VERSION(4, 20, 0)
#error "legacy.h only supports Linux 4.19"
#endif

#ifndef TWA_RESUME
#define TWA_RESUME true
#endif

#ifndef fallthrough
#define fallthrough                                                                                                    \
    do {                                                                                                               \
    } while (0)
#endif

#define copy_to_kernel_nofault(dst, src, size) probe_kernel_write(dst, src, size)
#define copy_from_user_nofault(dst, src, size) probe_user_read(dst, src, size)
#define copy_to_user_nofault(dst, src, size) probe_user_write(dst, src, size)
#define strncpy_from_user_nofault(dst, src, count) strncpy_from_unsafe_user(dst, src, count)

/* SELinux does not use LSM blobs yet */
#define selinux_cred(cred) ((struct task_security_struct *)(cred)->security)
#define selinux_inode(inode) ((struct inode_security_struct *)(inode)->i_security)

#endif
