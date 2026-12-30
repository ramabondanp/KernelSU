/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __KSU_H_LEGACY_POLICY
#define __KSU_H_LEGACY_POLICY

#include "security.h"
#include "ss/policydb.h"

/*
 * Linux 4.19 embeds the live policy in struct selinux_ss and protects it with
 * policy_rwlock. This is a private copy of it, not a kernel structure.
 */
struct selinux_policy {
    struct policydb policydb;
    u32 latest_granting; // generation of the live policy it was copied from
};

/* Stock policy as its own selinux_state, for the native security_*() calls. */
extern struct selinux_state *ksu_backup_state;

struct selinux_policy *ksu_copy_live_policy(void);
int ksu_publish_policy(struct selinux_policy *pol, u32 *seqno);
int ksu_create_backup_state(void);
void ksu_destroy_backup_state(void);

#endif
