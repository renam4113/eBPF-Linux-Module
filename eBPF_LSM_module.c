#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "file_event.h"
#include "acl_record.h"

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
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} managed_files SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16000);
	__type(key, struct acl_record);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} acl_records SEC(".maps");

<<<<<<< Updated upstream
static __always_inline __u8 *lookup_acl_entry(
	const struct file_key *file,
	__u32 id,
	enum acl_tag tag
)
{
	struct acl_record key = {};

	key.file = *file;
	key.id = id;
	key.tag = tag;
	return bpf_map_lookup_elem(&acl_records, &key);
}

struct acl_group_scan {
	struct group_info *groups;
	struct file_key file;
	__u32 owner_gid;
	__u8 permissions;
	bool owner_group_match;
	bool matched;
	bool named_match;
	bool read_error;
};

struct acl_create_group_scan {
	struct group_info *groups;
	struct file_key file;
	bool read_error;
};

static long scan_create_acl_group(__u32 index, void *context)
{
	struct acl_create_group_scan *scan = context;
	struct acl_record record = {};
	__u8 full_permissions = ACL_PERM_MASK;
	__u32 gid;

	if (BPF_CORE_READ_INTO(&gid, scan->groups, gid[index].val)) {
		scan->read_error = true;
		return 1;
	}

	record.file = scan->file;
	record.id = gid;
	record.tag = ACL_GROUP;
	if (bpf_map_update_elem(&acl_records, &record,
				&full_permissions, BPF_ANY))
		return 1;

	return 0;
}

static __always_inline bool create_acl_records(
	const struct file_key *file,
	__u32 owner_uid,
	__u32 owner_gid,
	struct group_info *group_info
)
{
	struct acl_record record = {};
	__u8 full_permissions = ACL_PERM_MASK;
	__u8 managed = 1;
	struct acl_create_group_scan scan = {};
	int group_count;
	long iterations;

	record.file = *file;
	record.id = owner_uid;
	record.tag = ACL_USER_OBJ;
	if (bpf_map_update_elem(&acl_records, &record, &full_permissions,
				BPF_ANY))
		return false;

	record.id = owner_gid;
	record.tag = ACL_GROUP_OBJ;
	if (bpf_map_update_elem(&acl_records, &record, &full_permissions,
				BPF_ANY))
		return false;

	if (group_info &&
	    bpf_core_read(&group_count, sizeof(group_count),
			  &group_info->ngroups))
		return false;
	if (!group_info)
		group_count = 0;
	if (group_count < 0 || group_count > ACL_MAX_GROUPS)
		return false;

	scan.groups = group_info;
	scan.file = *file;
	iterations = bpf_loop((__u32)group_count, scan_create_acl_group,
			      &scan, 0);
	if (scan.read_error || iterations != group_count)
		return false;

	record.id = 0;
	record.tag = ACL_MASK;
	if (bpf_map_update_elem(&acl_records, &record, &full_permissions,
				BPF_ANY))
		return false;

	if (bpf_map_update_elem(&managed_files, file, &managed, BPF_ANY))
		return false;

	return true;
}

static long scan_acl_group(__u32 index, void *context)
{
	struct acl_group_scan *scan = context;
	struct acl_record key = {};
	__u8 *permissions;
	__u32 gid;

	if (BPF_CORE_READ_INTO(&gid, scan->groups, gid[index].val)) {
		scan->read_error = true;
		return 1;
	}

	if (gid == scan->owner_gid) {
		scan->owner_group_match = true;
		scan->matched = true;
	}

	key.file = scan->file;
	key.id = gid;
	key.tag = ACL_GROUP;
	permissions = bpf_map_lookup_elem(&acl_records, &key);
	if (permissions) {
		scan->permissions |= *permissions;
		scan->matched = true;
		scan->named_match = true;
	}

	return 0;
}

static __always_inline bool acl_allows(
	const struct file_key *file,
	__u32 uid,
	__u32 gid,
	__u32 owner_uid,
	__u32 owner_gid,
	struct group_info *group_info,
	__u32 requested
)
{
	__u8 *permissions;
	__u8 *mask_entry;
	__u8 granted;
	__u8 mask = ACL_PERM_MASK;

	struct acl_group_scan scan = {};
	int group_count;
	long iterations;

	if (uid == owner_uid) {
		permissions = lookup_acl_entry(file, owner_uid, ACL_USER_OBJ);
		return permissions && ((*permissions & requested) == requested);
	}

	permissions = lookup_acl_entry(file, uid, ACL_USER);
	if (permissions){
		granted = *permissions;
		mask_entry = lookup_acl_entry(file, 0, ACL_MASK);
		if (mask_entry)
			mask = *mask_entry;
		granted &= mask;
		return (granted & requested) == requested;
	}

	permissions = lookup_acl_entry(file, gid, ACL_GROUP);
	if (permissions){
		granted = *permissions;
		mask_entry = lookup_acl_entry(file, 0, ACL_MASK);
		if (mask_entry)
			mask = *mask_entry;
		granted &= mask;
		return (granted & requested) == requested;
	}

	group_count = 0;
	if (group_info &&
	    bpf_core_read(&group_count, sizeof(group_count),
			  &group_info->ngroups))
		return false;
	if (group_count < 0 || group_count > ACL_MAX_GROUPS)
		return false;

	scan.groups = group_info;
	scan.file = *file;
	scan.owner_gid = owner_gid;
	scan.owner_group_match = gid == owner_gid;
	scan.matched = scan.owner_group_match;

	iterations = bpf_loop((__u32)group_count, scan_acl_group, &scan, 0);
	if (scan.read_error || iterations != group_count)
		return false;

	if (scan.owner_group_match) {
		permissions = lookup_acl_entry(file, owner_gid, ACL_GROUP_OBJ);
		if (permissions) {
			scan.permissions |= *permissions;
			scan.matched = true;
		}
	}

	if (scan.matched) {
		granted = scan.permissions;
		mask_entry = lookup_acl_entry(file, 0, ACL_MASK);
		if (scan.named_match && !mask_entry)
			return false;
		if (mask_entry)
			mask = *mask_entry;
		granted &= mask;
		return (granted & requested) == requested;
	}

	return false;
}

static __always_inline void submit_event(
	struct file *file,
	enum File_event_type type,
	__u32 access_mask,
	enum Decision decision
)
{
	struct file_event *event;
	__u64 uid_gid;
	long path_len;

	event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
	if (!event)
		return;

	__builtin_memset(event, 0, sizeof(*event));
	event->timestamp_ns = bpf_ktime_get_ns();
	uid_gid = bpf_get_current_uid_gid();
	event->uid = (__u32)uid_gid;
	event->gid = uid_gid >> 32;
	event->type = type;
	event->access_mask = access_mask;
	event->decision = decision;
	bpf_get_current_comm(event->comm, sizeof(event->comm));

	path_len = bpf_d_path(&file->f_path, event->path, sizeof(event->path));
	if (path_len < 0)
		event->path[0] = '\0';

	bpf_ringbuf_submit(event, 0);
}

static __always_inline __u32 mask_to_requested(int mask)
{
	__u32 requested = 0;

	if (mask & FILE_MAY_READ)  
		requested |= FILE_MAY_READ;
	if (mask & FILE_MAY_WRITE)  
		requested |= FILE_MAY_WRITE;
	if (mask & FILE_MAY_EXEC)   
		requested |= FILE_MAY_EXEC;
	if (mask & BPF_MAY_APPEND)
		requested |= FILE_MAY_WRITE;

	return requested;
}

=======
>>>>>>> Stashed changes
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
<<<<<<< Updated upstream
		submit_event(file, FILE_EVENT_EXEC, FILE_MAY_EXEC, DECISION_ALLOW);
=======
		submit_exec_event(&events, bprm, FILE_EVENT_EXEC, FILE_MAY_EXEC,
				  DECISION_ALLOW);
>>>>>>> Stashed changes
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
	may_exec = acl_allows(&acl_records, &acl_request);

<<<<<<< Updated upstream
	submit_event(
		file, FILE_EVENT_EXEC, FILE_MAY_EXEC,
=======
	submit_exec_event(
		&events, bprm, FILE_EVENT_EXEC, FILE_MAY_EXEC,
>>>>>>> Stashed changes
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
		struct acl_create_request acl_request = {
			.file = key,
			.owner_uid = owner_uid,
			.owner_gid = owner_gid,
			.group_info = group_info,
		};

		if (!create_acl_records(&acl_records, &managed_files,
					&acl_request))
			return -EACCES;
<<<<<<< Updated upstream
		submit_event(file, FILE_EVENT_OPEN, requested, DECISION_ALLOW);
=======
		submit_file_event(&events, file, FILE_EVENT_OPEN, requested,
				  DECISION_ALLOW);
>>>>>>> Stashed changes
		return 0;
	}

	if (!bpf_map_lookup_elem(&managed_files, &key)) {
<<<<<<< Updated upstream
		submit_event(file, FILE_EVENT_OPEN, requested, DECISION_ALLOW);
=======
		submit_file_event(&events, file, FILE_EVENT_OPEN, requested,
				  DECISION_ALLOW);
>>>>>>> Stashed changes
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
	may_open = acl_allows(&acl_records, &acl_request);

<<<<<<< Updated upstream
	submit_event(file, FILE_EVENT_OPEN, requested,
		     may_open ? DECISION_ALLOW : DECISION_DENY);
=======
	submit_file_event(&events, file, FILE_EVENT_OPEN, requested,
			  may_open ? DECISION_ALLOW : DECISION_DENY);
>>>>>>> Stashed changes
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
	allowed = acl_allows(&acl_records, &acl_request);

	submit_file_event(&events, file, FILE_EVENT_PERMISSION, requested,
			  allowed ? DECISION_ALLOW : DECISION_DENY);

	return allowed ? ret : -EACCES;

}


<<<<<<< Updated upstream
// поправить
SEC("lsm/mmap_file")
=======
SEC("lsm.s/mmap_file")
>>>>>>> Stashed changes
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
	allowed = acl_allows(&acl_records, &acl_request);

	submit_file_event(&events, file, FILE_EVENT_MMAP, requested,
			  allowed ? DECISION_ALLOW : DECISION_DENY);

	return allowed ? ret : -EACCES;
}

char LICENSE[] SEC("license") = "GPL";