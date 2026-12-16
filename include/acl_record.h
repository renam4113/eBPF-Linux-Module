#ifndef ACL_RECORD_H
#define ACL_RECORD_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#include <stdbool.h>
#endif

#define FILE_MAY_EXEC  1U
#define FILE_MAY_WRITE (1U << 1)
#define FILE_MAY_READ  (1U << 2)

enum acl_tag{
    ACL_USER_OBJ = 0,
    ACL_USER = 1,
    ACL_GROUP_OBJ = 2,
    ACL_GROUP = 3,
    ACL_MASK = 4,
    ACL_OTHER = 5
};


struct file_key {
    __u64 dev;
    __u64 ino;
};

struct security_label {
    __u32 confidentiality;
    __u64 rubrics;
};

struct acl_record{
    struct file_key file;
    __u32 id;
    enum acl_tag tag;
};

struct group_info;

struct acl_create_request {
	struct file_key file;
	__u32 owner_uid;
	__u32 owner_gid;
	struct group_info *group_info;
};

struct acl_access_request {
	struct file_key file;
	__u32 uid;
	__u32 gid;
	__u32 owner_uid;
	__u32 owner_gid;
	struct group_info *group_info;
	__u32 requested;
};

bool create_acl_records(
	void *acl_records_map,
	void *managed_files_map,
	void *users_map,
	const struct acl_create_request *request
);

bool acl_allows(
	void *acl_records_map,
	const struct acl_access_request *request
);

__u32 mask_to_requested(int mask);

#endif