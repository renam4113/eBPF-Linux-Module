#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "acl_record.h"

#include <bpf/bpf_core_read.h>

#define BPF_MAY_APPEND 0x8
#define ACL_PERM_MASK (FILE_MAY_READ | FILE_MAY_WRITE | FILE_MAY_EXEC)
#define ACL_MAX_GROUPS 65536

struct acl_group_scan {
	void *acl_records_map;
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
	void *acl_records_map;
	struct group_info *groups;
	struct file_key file;
	bool read_error;
};

static __always_inline __u8 *lookup_acl_entry(
	void *acl_records_map,
	const struct file_key *file,
	__u32 id,
	enum acl_tag tag
)
{
	struct acl_record key = {};

	key.file = *file;
	key.id = id;
	key.tag = tag;
	return bpf_map_lookup_elem(acl_records_map, &key);
}

static long scan_create_acl_group(__u32 index, void *context)
{
	struct acl_create_group_scan *scan = context;
	struct group_info *groups = scan->groups;
	struct acl_record record = {};
	__u8 full_permissions = ACL_PERM_MASK;
	__u32 gid;

	if (BPF_CORE_READ_INTO(&gid, groups, gid[index].val)) {
		scan->read_error = true;
		return 1;
	}

	record.file = scan->file;
	record.id = gid;
	record.tag = ACL_GROUP;
	if (bpf_map_update_elem(scan->acl_records_map, &record,
				&full_permissions, BPF_ANY))
		return 1;

	return 0;
}

bool create_acl_records(
	void *acl_records_map,
	void *managed_files_map,
	void *users_map,
	const struct acl_create_request *request
)
{
	const struct file_key *file = &request->file;
	__u32 owner_uid = request->owner_uid;
	__u32 owner_gid = request->owner_gid;
	struct group_info *group_info = request->group_info;
	struct acl_record record = {};
	__u8 full_permissions = ACL_PERM_MASK;
	struct security_label managed = {
		.confidentiality = 1,
		.rubrics = 0,
	};
	struct security_label *owner_label;
	struct acl_create_group_scan scan = {};
	int group_count;
	long iterations;

	owner_label = bpf_map_lookup_elem(users_map, &owner_uid);
	if (owner_label)
		managed = *owner_label;

	record.file = *file;
	record.id = owner_uid;
	record.tag = ACL_USER_OBJ;
	if (bpf_map_update_elem(acl_records_map, &record, &full_permissions,
				BPF_ANY))
		return false;

	record.id = owner_gid;
	record.tag = ACL_GROUP_OBJ;
	if (bpf_map_update_elem(acl_records_map, &record, &full_permissions,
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

	scan.acl_records_map = acl_records_map;
	scan.groups = group_info;
	scan.file = *file;
	iterations = bpf_loop((__u32)group_count, scan_create_acl_group,
			      &scan, 0);
	if (scan.read_error || iterations != group_count)
		return false;

	record.id = 0;
	record.tag = ACL_MASK;
	if (bpf_map_update_elem(acl_records_map, &record, &full_permissions,
				BPF_ANY))
		return false;

	if (bpf_map_update_elem(managed_files_map, file, &managed, BPF_ANY))
		return false;

	return true;
}

static long scan_acl_group(__u32 index, void *context)
{
	struct acl_group_scan *scan = context;
	struct group_info *groups = scan->groups;
	struct acl_record key = {};
	__u8 *permissions;
	__u32 gid;

	if (BPF_CORE_READ_INTO(&gid, groups, gid[index].val)) {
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
	permissions = bpf_map_lookup_elem(scan->acl_records_map, &key);
	if (permissions) {
		scan->permissions |= *permissions;
		scan->matched = true;
		scan->named_match = true;
	}

	return 0;
}

bool acl_allows(
	void *acl_records_map,
	const struct acl_access_request *request
)
{
	const struct file_key *file = &request->file;
	__u32 uid = request->uid;
	__u32 gid = request->gid;
	__u32 owner_uid = request->owner_uid;
	__u32 owner_gid = request->owner_gid;
	struct group_info *group_info = request->group_info;
	__u32 requested = request->requested;
	__u8 *permissions;
	__u8 *mask_entry;
	__u8 granted;
	__u8 mask = ACL_PERM_MASK;

	struct acl_group_scan scan = {};
	int group_count;
	long iterations;

	if (uid == owner_uid) {
		permissions = lookup_acl_entry(acl_records_map, file, owner_uid,
					       ACL_USER_OBJ);
		return permissions && ((*permissions & requested) == requested);
	}

	permissions = lookup_acl_entry(acl_records_map, file, uid, ACL_USER);
	if (permissions) {
		granted = *permissions;
		mask_entry = lookup_acl_entry(acl_records_map, file, 0, ACL_MASK);
		if (mask_entry)
			mask = *mask_entry;
		granted &= mask;
		return (granted & requested) == requested;
	}

	permissions = lookup_acl_entry(acl_records_map, file, gid, ACL_GROUP);
	if (permissions) {
		granted = *permissions;
		mask_entry = lookup_acl_entry(acl_records_map, file, 0, ACL_MASK);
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

	scan.acl_records_map = acl_records_map;
	scan.groups = group_info;
	scan.file = *file;
	scan.owner_gid = owner_gid;
	scan.owner_group_match = gid == owner_gid;
	scan.matched = scan.owner_group_match;

	iterations = bpf_loop((__u32)group_count, scan_acl_group, &scan, 0);
	if (scan.read_error || iterations != group_count)
		return false;

	if (scan.owner_group_match) {
		permissions = lookup_acl_entry(acl_records_map, file, owner_gid,
					       ACL_GROUP_OBJ);
		if (permissions) {
			scan.permissions |= *permissions;
			scan.matched = true;
		}
	}

	if (scan.matched) {
		granted = scan.permissions;
		mask_entry = lookup_acl_entry(acl_records_map, file, 0, ACL_MASK);
		if (scan.named_match && !mask_entry)
			return false;
		if (mask_entry)
			mask = *mask_entry;
		granted &= mask;
		return (granted & requested) == requested;
	}

	return false;
}

__u32 mask_to_requested(int mask)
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
