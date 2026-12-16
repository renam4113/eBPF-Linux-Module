#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "file_event.h"
#include "acl_record.h"
#include "rubric.h"
#include "mac_helper.h"

#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define BPF_MAY_APPEND 0x8
#define BPF_PROT_READ  0x1
#define BPF_PROT_WRITE 0x2
#define BPF_PROT_EXEC  0x4
#define BPF_MAP_SHARED 0x1
#define FILE_MODE_READ 0x1
#define FILE_MODE_WRITE 0x2
#define EACCES 13
#define FMODE_CREATED (1U << 20)

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events SEC(".maps");

struct{
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 100);
	__type(key, struct file_key);
	__type(value, struct security_label);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} managed_files SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16000);
	__type(key, struct acl_record);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} acl_records SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, struct security_label);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} users SEC(".maps");

static __always_inline __u32 prot_to_requested(unsigned long prot, unsigned long flags)
{
	__u32 requested = 0;

	if (prot & BPF_PROT_READ)
		requested |= FILE_MAY_READ;
	if (prot & BPF_PROT_EXEC)
		requested |= FILE_MAY_EXEC;
	if ((prot & BPF_PROT_WRITE) && (flags & BPF_MAP_SHARED))
		requested |= FILE_MAY_WRITE;

	return requested;
}


SEC("lsm/bprm_check_security")
int BPF_PROG(
	log_bprm_check_security, 
	struct linux_binprm *bprm,
	int ret)
{
	struct file *file;
	struct inode *inode;
	struct cred *cred;
	struct group_info *group_info;
	struct file_key key = {};
	__u32 uid;
	__u32 gid;
	__u32 owner_uid;
	__u32 owner_gid;
	__u32 requested = FILE_MAY_EXEC;
	bool may_exec;

	if (ret)
		return ret;

	if (!bprm)
		return 0;

	file = BPF_CORE_READ(bprm, file);
	inode = BPF_CORE_READ(file, f_inode);
	key.ino = BPF_CORE_READ(inode, i_ino);
	key.dev = BPF_CORE_READ(inode, i_sb, s_dev);

	if (!bpf_map_lookup_elem(&managed_files, &key)) {
		submit_exec_event(&events, bprm, FILE_EVENT_EXEC,
				  FILE_EVENT_REQUEST(FILE_MAY_EXEC, ""), DECISION_ALLOW);
		return 0;
	}

	cred = BPF_CORE_READ(bprm, cred);
	if (!cred)
		return -EACCES;

	__u64 uid_gid = bpf_get_current_uid_gid();
	uid = (__u32)uid_gid;
	gid = (__u32)(uid_gid >> 32);

	owner_uid = BPF_CORE_READ(inode, i_uid.val);
	owner_gid = BPF_CORE_READ(inode, i_gid.val);
	group_info = BPF_CORE_READ(cred, group_info);

	struct acl_access_request acl_request = {
		.file = key,
		.uid = uid,
		.gid = gid,
		.owner_uid = owner_uid,
		.owner_gid = owner_gid,
		.group_info = group_info,
		.requested = requested,
	};

	struct rubric_access_request rubric_request = {
		.file = key,
		.uid = uid,
		.requested = requested,   
	};

	struct mac_access_request mac_request = {
		.file = key,
		.user_uid = uid,
		.requested = requested,
	};

	bool acl_allowed = acl_allows(&acl_records, &acl_request);
	bool mac_allowed = mac_allows(&users, &managed_files, &mac_request);
	bool rubric_allowed =
		rubric_allows(&managed_files, &users, &rubric_request);
	const char *deny_reason = "";

	may_exec = acl_allowed && mac_allowed && rubric_allowed;
	if (!may_exec) {
		if (!acl_allowed)
			deny_reason = "ACL denied access";
		else if (!mac_allowed)
			deny_reason = "mandatory confidentiality policy denied access";
		else
			deny_reason = "rubric policy denied access";
	}

	submit_exec_event(
		&events, bprm, FILE_EVENT_EXEC,
		FILE_EVENT_REQUEST(FILE_MAY_EXEC, deny_reason),
		may_exec ? DECISION_ALLOW : DECISION_DENY);

	return may_exec ? 0 : -EACCES;
}

 
SEC("lsm/file_open")
int BPF_PROG(log_file_open, struct file *file, int ret)
{
	struct inode *inode;
	const struct cred *file_cred;
	struct group_info *group_info;
	struct file_key key = {};
	__u32 f_mode;
	__u32 uid, gid, owner_uid, owner_gid;
	bool may_open;
	__u32 requested = 0;

	if (ret || !file)
		return ret;

	inode = BPF_CORE_READ(file, f_inode);
	file_cred = BPF_CORE_READ(file, f_cred);
	if (!inode || !file_cred)
		return -EACCES;

	key.ino = BPF_CORE_READ(inode, i_ino);
	key.dev = BPF_CORE_READ(inode, i_sb, s_dev);

	__u64 uid_gid = bpf_get_current_uid_gid();
	uid = (__u32)uid_gid;
	gid = (__u32)(uid_gid >> 32);

	owner_uid = BPF_CORE_READ(inode, i_uid.val);
	owner_gid = BPF_CORE_READ(inode, i_gid.val);
	group_info = BPF_CORE_READ(file_cred, group_info);

	f_mode = BPF_CORE_READ(file, f_mode);
	if (f_mode & FILE_MODE_READ)
		requested |= FILE_MAY_READ;
	if (f_mode & FILE_MODE_WRITE)
		requested |= FILE_MAY_WRITE;

	if (f_mode & FMODE_CREATED) {
		struct acl_create_request acl_create = {
			.file = key,
			.owner_uid = owner_uid,
			.owner_gid = owner_gid,
			.group_info = group_info,
		};

		if (!create_acl_records(&acl_records, &managed_files,
					&users, &acl_create))
			return -EACCES;

		submit_file_event(&events, file, FILE_EVENT_OPEN,
				  FILE_EVENT_REQUEST(requested, ""), DECISION_ALLOW);
		return 0;
	}

	if (!bpf_map_lookup_elem(&managed_files, &key)) {
		submit_file_event(&events, file, FILE_EVENT_OPEN,
				  FILE_EVENT_REQUEST(requested, ""), DECISION_ALLOW);
		return 0;
	}

	struct acl_access_request acl_request = {
		.file = key,
		.uid = uid,
		.gid = gid,
		.owner_uid = owner_uid,
		.owner_gid = owner_gid,
		.group_info = group_info,
		.requested = requested,
	};
	struct rubric_access_request rubric_request = {
		.file = key,
		.uid = uid,
		.requested = requested,
	};
	struct mac_access_request mac_request = {
		.file = key,
		.user_uid = uid,
		.requested = requested,
	};

	bool acl_allowed = acl_allows(&acl_records, &acl_request);
	bool mac_allowed = mac_allows(&users, &managed_files, &mac_request);
	bool rubric_allowed =
		rubric_allows(&managed_files, &users, &rubric_request);
	const char *deny_reason = "";

	may_open = acl_allowed && mac_allowed && rubric_allowed;
	if (!may_open) {
		if (!acl_allowed)
			deny_reason = "ACL denied access";
		else if (!mac_allowed)
			deny_reason = "mandatory confidentiality policy denied access";
		else
			deny_reason = "rubric policy denied access";
	}

	submit_file_event(&events, file, FILE_EVENT_OPEN,
			  FILE_EVENT_REQUEST(requested, deny_reason),
			  may_open ? DECISION_ALLOW : DECISION_DENY);
	return may_open ? 0 : -EACCES;
}


SEC("lsm.s/file_permission")
int BPF_PROG(log_file_permission, struct file *file, int mask, int ret)
{
	struct inode *inode;
	const struct cred *file_cred;
	struct group_info *group_info;
	struct file_key key = {};
	__u32 uid, gid, owner_uid, owner_gid;
	__u32 requested;
	__u64 uid_gid;
	bool allowed;

	if (ret || !file)
		return ret;

	requested = mask_to_requested(mask);
	if (!requested)
		return ret;

	inode = BPF_CORE_READ(file, f_inode);
	file_cred = BPF_CORE_READ(file, f_cred);
	if (!inode || !file_cred)
		return -EACCES;

	key.ino = BPF_CORE_READ(inode, i_ino);
	key.dev = BPF_CORE_READ(inode, i_sb, s_dev);

	if (!bpf_map_lookup_elem(&managed_files, &key))
		return ret;   

	uid_gid = bpf_get_current_uid_gid();
	uid = (__u32)uid_gid;
	gid = (__u32)(uid_gid >> 32);

	owner_uid = BPF_CORE_READ(inode, i_uid.val);
	owner_gid = BPF_CORE_READ(inode, i_gid.val);
	group_info = BPF_CORE_READ(file_cred, group_info);

	struct acl_access_request acl_request = {
		.file = key,
		.uid = uid,
		.gid = gid,
		.owner_uid = owner_uid,
		.owner_gid = owner_gid,
		.group_info = group_info,
		.requested = requested,
	};

	struct rubric_access_request rubric_request = {
		.file = key,
		.uid = uid,
		.requested = requested,
	};
	struct mac_access_request mac_request = {
		.file = key,
		.user_uid = uid,
		.requested = requested,
	};

	bool acl_allowed = acl_allows(&acl_records, &acl_request);
	bool mac_allowed = mac_allows(&users, &managed_files, &mac_request);
	bool rubric_allowed =
		rubric_allows(&managed_files, &users, &rubric_request);
	const char *deny_reason = "";

	allowed = acl_allowed && mac_allowed && rubric_allowed;
	if (!allowed) {
		if (!acl_allowed)
			deny_reason = "ACL denied access";
		else if (!mac_allowed)
			deny_reason = "mandatory confidentiality policy denied access";
		else
			deny_reason = "rubric policy denied access";
	}

	submit_file_event(&events, file, FILE_EVENT_PERMISSION,
			  FILE_EVENT_REQUEST(requested, deny_reason),
			  allowed ? DECISION_ALLOW : DECISION_DENY);

	return allowed ? ret : -EACCES;

}


SEC("lsm.s/mmap_file")
int BPF_PROG(log_mmap_file, struct file *file, unsigned long reqprot, unsigned long prot, unsigned long flags, int ret)
{
	struct inode *inode;
	const struct cred *file_cred;
	struct group_info *group_info;
	struct file_key key = {};
	__u32 uid, gid, owner_uid, owner_gid;
	__u32 requested;
	__u64 uid_gid;
	bool allowed;

	(void)reqprot;   

	if (ret)
		return ret;

	if (!file)
		return ret;   

	requested = prot_to_requested(prot, flags);
	if (!requested)
		return ret;

	inode = BPF_CORE_READ(file, f_inode);
	file_cred = BPF_CORE_READ(file, f_cred);
	if (!inode || !file_cred)
		return -EACCES;

	key.ino = BPF_CORE_READ(inode, i_ino);
	key.dev = BPF_CORE_READ(inode, i_sb, s_dev);

	if (!bpf_map_lookup_elem(&managed_files, &key))
		return ret;   

	uid_gid = bpf_get_current_uid_gid();
	uid = (__u32)uid_gid;
	gid = (__u32)(uid_gid >> 32);

	owner_uid = BPF_CORE_READ(inode, i_uid.val);
	owner_gid = BPF_CORE_READ(inode, i_gid.val);
	group_info = BPF_CORE_READ(file_cred, group_info);

	struct acl_access_request acl_request = {
		.file = key,
		.uid = uid,
		.gid = gid,
		.owner_uid = owner_uid,
		.owner_gid = owner_gid,
		.group_info = group_info,
		.requested = requested,
	};
	struct rubric_access_request rubric_request = {
		.file = key,
		.uid = uid,
		.requested = requested,
	};
	struct mac_access_request mac_request = {
		.file = key,
		.user_uid = uid,
		.requested = requested,
	};

	bool acl_allowed = acl_allows(&acl_records, &acl_request);
	bool mac_allowed = mac_allows(&users, &managed_files, &mac_request);
	bool rubric_allowed =
		rubric_allows(&managed_files, &users, &rubric_request);
	const char *deny_reason = "";

	allowed = acl_allowed && mac_allowed && rubric_allowed;
	if (!allowed) {
		if (!acl_allowed)
			deny_reason = "ACL denied access";
		else if (!mac_allowed)
			deny_reason = "mandatory confidentiality policy denied access";
		else
			deny_reason = "rubric policy denied access";
	}

	submit_file_event(&events, file, FILE_EVENT_MMAP,
			  FILE_EVENT_REQUEST(requested, deny_reason),
			  allowed ? DECISION_ALLOW : DECISION_DENY);

	return allowed ? ret : -EACCES;
}

char LICENSE[] SEC("license") = "GPL";