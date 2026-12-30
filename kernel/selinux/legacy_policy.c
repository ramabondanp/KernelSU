// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copy and replace the live SELinux policy on Linux 4.19.
 */
#include <linux/err.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>

#include "klog.h" // IWYU pragma: keep
#include "selinux/legacy_policy.h"
#include "selinux/sepolicy.h"
#include "ss/services.h"
#include "ss/sidtab.h"

struct selinux_state *ksu_backup_state;

struct ksu_backup {
    struct selinux_state state;
    struct selinux_ss ss;
    struct sidtab sidtab;
};

/*
 * Serialize the live policy and parse the result, the same way a policy load
 * does. No other code can see the copy, so rules may be added while sleeping.
 */
struct selinux_policy *ksu_copy_live_policy(void)
{
    struct selinux_ss *ss = selinux_state.ss;
    struct policydb *live = &ss->policydb;
    struct selinux_policy *pol;
    struct policy_file fp;
    size_t len, accounted;
    void *data;
    u32 generation;
    bool route;
    int ret;

    if (!selinux_state.initialized)
        return ERR_PTR(-ENODEV);

    pol = kzalloc(sizeof(*pol), GFP_KERNEL);
    if (!pol)
        return ERR_PTR(-ENOMEM);

    // policydb_read() adds each type to its own attribute map, so the written
    // policy may be larger than the loaded one. put_entry() does not check for
    // space.
retry:
    read_lock(&ss->policy_rwlock);
    accounted = live->len;
    len = accounted + (size_t)live->p_types.nprim * (sizeof(u32) + sizeof(u64));
    generation = ss->latest_granting;
    read_unlock(&ss->policy_rwlock);

    data = vmalloc(len);
    if (!data) {
        ret = -ENOMEM;
        goto err_free_policy;
    }

    fp.data = data;
    fp.len = len;
    read_lock(&ss->policy_rwlock);
    if (ss->latest_granting != generation) {
        read_unlock(&ss->policy_rwlock);
        vfree(data);
        goto retry;
    }
    ret = policydb_write(live, &fp);
    route = live->android_netlink_route;
    read_unlock(&ss->policy_rwlock);
    if (ret) {
        pr_err("sepolicy: policydb_write: %d\n", ret);
        goto err_free_data;
    }

    len -= fp.len;
    pr_info("sepolicy: copied %zu bytes, accounted %zu\n", len, accounted);
    fp.data = data;
    fp.len = len;
    ret = policydb_read(&pol->policydb, &fp);
    if (ret) {
        pr_err("sepolicy: policydb_read: %d\n", ret);
        goto err_free_data;
    }

    // policydb_write() does not store this Android flag
    pol->policydb.android_netlink_route = route;
    pol->policydb.len = len;
    pol->latest_granting = generation;
    vfree(data);
    return pol;

err_free_data:
    vfree(data);
err_free_policy:
    kfree(pol);
    return ERR_PTR(ret);
}

/*
 * Replace the live policy with @pol and free @pol. Existing SIDs, classes and
 * booleans stay valid because KernelSU only appends types and rules.
 *
 * Returns -EAGAIN and leaves @pol alone if the live policy changed after the
 * copy was made. A policy load through selinuxfs prepares its swap without
 * policy_rwlock, so it must not run at the same time. Only init loads policy,
 * before the second stage that calls this.
 */
int ksu_publish_policy(struct selinux_policy *pol, u32 *seqno)
{
    struct selinux_ss *ss = selinux_state.ss;
    struct policydb *old;

    old = kmalloc(sizeof(*old), GFP_KERNEL);
    if (!old)
        return -ENOMEM;

    write_lock_irq(&ss->policy_rwlock);
    if (ss->latest_granting != pol->latest_granting) {
        write_unlock_irq(&ss->policy_rwlock);
        kfree(old);
        return -EAGAIN;
    }
    memcpy(old, &ss->policydb, sizeof(*old));
    memcpy(&ss->policydb, &pol->policydb, sizeof(*old));
    *seqno = ++ss->latest_granting;
    write_unlock_irq(&ss->policy_rwlock);

    policydb_destroy(old);
    kfree(old);
    kfree(pol);
    return 0;
}

int ksu_create_backup_state(void)
{
    struct selinux_policy *pol;
    struct ksu_backup *backup;
    int ret;

    if (ksu_backup_state)
        return 0;

    pol = ksu_copy_live_policy();
    if (IS_ERR(pol))
        return PTR_ERR(pol);

    backup = kvzalloc(sizeof(*backup), GFP_KERNEL);
    if (!backup) {
        ksu_destroy_sepolicy(pol);
        return -ENOMEM;
    }

    ret = policydb_load_isids(&pol->policydb, &backup->sidtab);
    if (ret) {
        ksu_destroy_sepolicy(pol);
        kvfree(backup);
        return ret;
    }

    memcpy(&backup->ss.policydb, &pol->policydb, sizeof(pol->policydb));
    kfree(pol);
    rwlock_init(&backup->ss.policy_rwlock);
    mutex_init(&backup->ss.status_lock);
    backup->ss.sidtab = &backup->sidtab;
    backup->state.ss = &backup->ss;
    backup->state.initialized = true;
    ksu_backup_state = &backup->state;
    return 0;
}

void ksu_destroy_backup_state(void)
{
    struct ksu_backup *backup;

    if (!ksu_backup_state)
        return;

    backup = container_of(ksu_backup_state, struct ksu_backup, state);
    ksu_backup_state = NULL;
    sidtab_destroy(&backup->sidtab);
    policydb_destroy(&backup->ss.policydb);
    kvfree(backup);
}
