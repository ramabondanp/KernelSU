// SPDX-License-Identifier: GPL-2.0-only
/*
 * selinux_hide for Linux 4.19.
 *
 * Apps get answers from a private copy of the stock policy. SELinux functions
 * take a struct selinux_state here, so the native parser and access check are
 * called on the copy and nothing has to be duplicated.
 */
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/jump_label.h>
#include <linux/lsm_hooks.h>
#include <linux/mutex.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/xattr.h>

#include "avc.h"
#include "objsec.h"
#include "security.h"
#include "ss/services.h"

#include "feature/selinux_hide.h"
#include "hook/lsm_hook.h"
#include "hook/patch_memory.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep
#include "ksu.h"
#include "policy/feature.h"
#include "selinux/legacy_policy.h"
#include "selinux/selinux.h"

#define KSU_FIRST_APP_UID 10000

// Inode numbers from security/selinux/selinuxfs.c
#define KSU_SEL_CONTEXT 5
#define KSU_SEL_ACCESS 6

typedef ssize_t (*write_op_fn)(struct file *, char *, size_t);
typedef int (*open_fn)(struct inode *, struct file *);
typedef typeof(((union security_list_options *)0)->setprocattr) setprocattr_fn;
typedef typeof(((union security_list_options *)0)->inode_setxattr) inode_setxattr_fn;

static DEFINE_MUTEX(selinux_hide_mutex);
static bool ksu_selinux_hide_enabled __read_mostly;
static bool ksu_selinux_hide_running __read_mostly;
static bool ksu_selinux_hide_keep_backup __read_mostly;

static write_op_fn *context_write, *access_write;
static write_op_fn orig_context_write, orig_access_write;
static open_fn *status_open;
static open_fn orig_status_open;
static int (*inode_doinit_with_dentry_fn)(struct inode *inode, struct dentry *dentry);

static DEFINE_STATIC_KEY_FALSE(fake_status_initialize_key);
static struct page *fake_status;

static bool is_app(void)
{
    return current_uid().val >= KSU_FIRST_APP_UID;
}

static ssize_t my_write_context(struct file *file, char *buf, size_t size)
{
    char *canon = NULL;
    ssize_t length;
    u32 sid, len;

    if (likely(!is_app()))
        return orig_context_write(file, buf, size);

    length = avc_has_perm(&selinux_state, current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY,
                          SECURITY__CHECK_CONTEXT, NULL);
    if (length)
        return length;
    length = security_context_to_sid(ksu_backup_state, buf, size, &sid, GFP_KERNEL);
    if (length)
        return length;
    length = security_sid_to_context(ksu_backup_state, sid, &canon, &len);
    if (length)
        return length;

    if (len > SIMPLE_TRANSACTION_LIMIT) {
        length = -ERANGE;
    } else {
        memcpy(buf, canon, len);
        length = len;
    }
    kfree(canon);
    return length;
}

static ssize_t my_write_access(struct file *file, char *buf, size_t size)
{
    char *scon = NULL, *tcon = NULL;
    struct av_decision avd;
    ssize_t length;
    u32 ssid, tsid;
    u16 tclass;

    if (likely(!is_app()))
        return orig_access_write(file, buf, size);

    length = avc_has_perm(&selinux_state, current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY, SECURITY__COMPUTE_AV,
                          NULL);
    if (length)
        return length;

    length = -ENOMEM;
    scon = kzalloc(size + 1, GFP_KERNEL);
    tcon = kzalloc(size + 1, GFP_KERNEL);
    if (!scon || !tcon)
        goto out;

    length = -EINVAL;
    if (sscanf(buf, "%s %s %hu", scon, tcon, &tclass) != 3)
        goto out;

    length = security_context_to_sid(ksu_backup_state, scon, strlen(scon), &ssid, GFP_KERNEL);
    if (length)
        goto out;
    length = security_context_to_sid(ksu_backup_state, tcon, strlen(tcon), &tsid, GFP_KERNEL);
    if (length)
        goto out;

    security_compute_av_user(ksu_backup_state, ssid, tsid, tclass, &avd);

    // A stock boot loads the policy once
    avd.seqno = 1;
    length = scnprintf(buf, SIMPLE_TRANSACTION_LIMIT, "%x %x %x %x %u %x", avd.allowed, 0xffffffff, avd.auditallow,
                       avd.auditdeny, avd.seqno, avd.flags);
out:
    kfree(tcon);
    kfree(scon);
    return length;
}

static int my_setprocattr(const char *name, void *value, size_t size);
static struct ksu_lsm_hook selinux_setprocattr_hook =
    KSU_LSM_HOOK_INIT(setprocattr, "selinux_setprocattr", my_setprocattr, 0);

/* Reject contexts the stock policy does not know, then let SELinux decide. */
static int __nocfi my_setprocattr(const char *name, void *value, size_t size)
{
    const char *str = value;
    size_t len = size;
    int error;
    u32 sid;

    if (likely(!is_app()) || strcmp(name, "current"))
        goto call_orig;

    sid = current_sid();
    error = avc_has_perm(&selinux_state, sid, sid, SECCLASS_PROCESS, PROCESS__SETCURRENT, NULL);
    if (error)
        return error;

    if (len && str[0] && str[0] != '\n') {
        if (str[len - 1] == '\n')
            len--;
        error = security_context_to_sid(ksu_backup_state, str, len, &sid, GFP_KERNEL);
        if (error)
            return error;
    }

call_orig:
    return ((setprocattr_fn)selinux_setprocattr_hook.original)(name, value, size);
}

static int my_inode_setxattr(struct dentry *dentry, const char *name, const void *value, size_t size, int flags);
static struct ksu_lsm_hook selinux_inode_setxattr_hook =
    KSU_LSM_HOOK_INIT(inode_setxattr, "selinux_inode_setxattr", my_inode_setxattr, 0);

/* The checks SELinux makes before it rejects an unknown context. */
static int __nocfi reject_unknown_label(struct dentry *dentry, const void *value, size_t size)
{
    struct inode *inode = d_backing_inode(dentry);
    struct superblock_security_struct *sbsec = inode->i_sb->s_security;
    struct inode_security_struct *isec = selinux_inode(inode);
    struct common_audit_data ad;
    struct audit_buffer *ab;
    size_t audit_size = value ? size : 0;
    int rc;

    if (!(sbsec->flags & SBLABEL_MNT))
        return -EOPNOTSUPP;
    if (!inode_owner_or_capable(inode))
        return -EPERM;

    // Like backing_inode_security(), keep the old label if a reload fails
    if (READ_ONCE(isec->initialized) != LABEL_INITIALIZED)
        inode_doinit_with_dentry_fn(inode, dentry);

    ad.type = LSM_AUDIT_DATA_DENTRY;
    ad.u.dentry = dentry;
    rc = avc_has_perm(&selinux_state, current_sid(), isec->sid, isec->sclass, FILE__RELABELFROM, &ad);
    if (rc)
        return rc;

    // Strip only the final NUL, so embedded ones stay in the audit log
    if (audit_size && ((const char *)value)[audit_size - 1] == '\0')
        audit_size--;
    ab = audit_log_start(audit_context(), GFP_ATOMIC, AUDIT_SELINUX_ERR);
    if (ab) {
        audit_log_format(ab, "op=setxattr invalid_context=");
        audit_log_n_untrustedstring(ab, value, audit_size);
        audit_log_end(ab);
    }
    return -EINVAL;
}

static int __nocfi my_inode_setxattr(struct dentry *dentry, const char *name, const void *value, size_t size, int flags)
{
    u32 sid;

    if (unlikely(is_app()) && !strcmp(name, XATTR_NAME_SELINUX) &&
        cap_capable(current_cred(), &init_user_ns, CAP_MAC_ADMIN, CAP_OPT_NOAUDIT) &&
        security_context_to_sid(ksu_backup_state, value, size, &sid, GFP_KERNEL) == -EINVAL)
        return reject_unknown_label(dentry, value, size);

    return ((inode_setxattr_fn)selinux_inode_setxattr_hook.original)(dentry, name, value, size, flags);
}

static void initialize_fake_status(void)
{
    struct selinux_ss *ss = selinux_state.ss;
    struct selinux_kernel_status *status;
    struct page *page;

    mutex_lock(&ss->status_lock);
    if (fake_status)
        goto out;
    if (!ss->status_page) {
        pr_warn("%s: status_page not exist\n", __func__);
        goto out;
    }
    status = page_address(ss->status_page);
    if (!status->enforcing) {
        pr_warn("%s: skip not enforcing\n", __func__);
        goto out;
    }

    page = alloc_page(GFP_KERNEL | __GFP_ZERO);
    if (!page) {
        pr_err("%s: failed to allocate page\n", __func__);
        goto out;
    }
    memcpy(page_address(page), status, sizeof(*status));
    fake_status = page;
    pr_info("%s: sequence=%d, policyload=%d, enforcing=%d\n", __func__, status->sequence, status->policyload,
            status->enforcing);
out:
    mutex_unlock(&ss->status_lock);
}

static int my_status_open(struct inode *inode, struct file *filp)
{
    int ret;

    if (is_app() && ksu_selinux_hide_enabled && fake_status) {
        filp->private_data = fake_status;
        return 0;
    }

    ret = orig_status_open(inode, filp);
    if (static_branch_unlikely(&fake_status_initialize_key) && !ret && !fake_status)
        initialize_fake_status();
    return ret;
}

static void hook_status_open(void)
{
    open_fn new_fn = my_status_open;
    struct file_operations *ops;
    int ret;

    if (orig_status_open)
        return;
    if (!status_open) {
        ops = (struct file_operations *)find_kernel_symbol_exact("sel_handle_status_ops");
        if (!ops) {
            pr_err("selinux_hide: sel_handle_status_ops not found, fake status will not work\n");
            return;
        }
        status_open = &ops->open;
    }
    orig_status_open = *status_open;
    ret = ksu_patch_text(status_open, &new_fn, sizeof(new_fn), KSU_PATCH_TEXT_FLUSH_DCACHE);
    if (ret) {
        pr_err("selinux_hide: patch sel_open_handle_status err: %d\n", ret);
        orig_status_open = NULL;
    }
}

static int hook_write_op(write_op_fn *slot, write_op_fn *orig, write_op_fn new_fn)
{
    int ret;

    *orig = *slot;
    ret = ksu_patch_text(slot, &new_fn, sizeof(new_fn), KSU_PATCH_TEXT_FLUSH_DCACHE);
    if (ret)
        *orig = NULL;
    return ret;
}

/* Keep the original pointers: a reader may still be inside a hook. */
static void unhook_write_op(write_op_fn *slot, write_op_fn *orig)
{
    int ret;

    if (!*orig || *slot == *orig)
        return;
    ret = ksu_patch_text(slot, orig, sizeof(*orig), KSU_PATCH_TEXT_FLUSH_DCACHE);
    if (ret)
        pr_err("selinux_hide: restore write_op err: %d\n", ret);
}

static void ksu_selinux_hide_disable(void)
{
    pr_info("selinux_hide: exit selinux hide\n");
    ksu_lsm_unhook(&selinux_inode_setxattr_hook);
    ksu_lsm_unhook(&selinux_setprocattr_hook);
    unhook_write_op(access_write, &orig_access_write);
    unhook_write_op(context_write, &orig_context_write);
}

static int ksu_selinux_hide_enable(void)
{
    write_op_fn *write_op;
    int ret;

    pr_info("selinux_hide: init selinux hide\n");
    if (!ksu_backup_state) {
        pr_err("no backup sepolicy available, please save feature and reboot to retry!\n");
        return -EAGAIN;
    }

    write_op = (write_op_fn *)find_kernel_symbol_exact("write_op");
    inode_doinit_with_dentry_fn = ksu_resolve_symbol_for_functable_hook("inode_doinit_with_dentry");
    // Set the originals before the hooks are visible to other CPUs
    selinux_setprocattr_hook.original = ksu_resolve_symbol_for_functable_hook("selinux_setprocattr");
    selinux_inode_setxattr_hook.original = ksu_resolve_symbol_for_functable_hook("selinux_inode_setxattr");
    if (!write_op || !inode_doinit_with_dentry_fn || !selinux_setprocattr_hook.original ||
        !selinux_inode_setxattr_hook.original) {
        pr_err("selinux_hide: SELinux symbols not found\n");
        return -ENOSYS;
    }
    context_write = &write_op[KSU_SEL_CONTEXT];
    access_write = &write_op[KSU_SEL_ACCESS];

    hook_status_open();

    // Keep the backup once hooks may run, including failed attempts
    ksu_selinux_hide_keep_backup = true;
    ret = hook_write_op(context_write, &orig_context_write, my_write_context);
    if (!ret)
        ret = hook_write_op(access_write, &orig_access_write, my_write_access);
    if (!ret)
        ret = ksu_lsm_hook(&selinux_setprocattr_hook);
    if (!ret)
        ret = ksu_lsm_hook(&selinux_inode_setxattr_hook);
    if (ret) {
        pr_err("selinux_hide: hook err: %d\n", ret);
        ksu_selinux_hide_disable();
        return -ENOSYS;
    }
    return 0;
}

static int selinux_hide_feature_get(u64 *value)
{
    *value = ksu_selinux_hide_enabled ? 1 : 0;
    return 0;
}

static int selinux_hide_feature_set(u64 value)
{
    bool enable = value != 0;
    int ret = 0;

    pr_info("selinux_hide: set to %d\n", enable);
    mutex_lock(&selinux_hide_mutex);
    ksu_selinux_hide_enabled = enable;
    if (enable && !ksu_selinux_hide_running) {
        ret = ksu_selinux_hide_enable();
        ksu_selinux_hide_running = !ret;
    } else if (!enable && ksu_selinux_hide_running) {
        ksu_selinux_hide_disable();
        ksu_selinux_hide_running = false;
    }
    mutex_unlock(&selinux_hide_mutex);
    return ret;
}

static const struct ksu_feature_handler selinux_hide_handler = {
    .feature_id = KSU_FEATURE_SELINUX_HIDE,
    .name = "selinux_hide",
    .get_handler = selinux_hide_feature_get,
    .set_handler = selinux_hide_feature_set,
};

void ksu_selinux_hide_handle_second_stage(void)
{
    initialize_fake_status();
    if (fake_status)
        static_branch_disable(&fake_status_initialize_key);
    else
        pr_warn("selinux_hide: fake status need late initialization\n");
}

void ksu_selinux_hide_handle_post_fs_data(void)
{
    static_branch_disable(&fake_status_initialize_key);
    if (!fake_status)
        pr_err("selinux_hide: fake status is not initialized after post-fs-data!\n");
}

void ksu_selinux_hide_drop_backup_if_unused(void)
{
    mutex_lock(&selinux_hide_mutex);
    if (!ksu_selinux_hide_keep_backup && ksu_backup_state) {
        pr_info("selinux_hide is not enabled - drop backup sepolicy\n");
        ksu_destroy_backup_state();
    }
    mutex_unlock(&selinux_hide_mutex);
}

void __init ksu_selinux_hide_init(void)
{
    if (ksu_register_feature_handler(&selinux_hide_handler))
        pr_err("Failed to register selinux_hide feature handler\n");
    static_branch_enable(&fake_status_initialize_key);
    hook_status_open();
}

void __exit ksu_selinux_hide_exit(void)
{
    // Linux 4.19 only supports KernelSU built into the kernel
}
