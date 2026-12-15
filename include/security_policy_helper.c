#include "security_policy_helper.h"

#include <bpf/bpf.h>
#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

const char *managed_files_path = "/sys/fs/bpf/managed_files";
const char *acl_records_path = "/sys/fs/bpf/acl_records";

static int get_file_key(const char *file_path, struct stat *sb,
			struct file_key *key)
{
	if (stat(file_path, sb) != 0) {
		perror("stat");
		return -1;
	}

	key->dev = ((__u64)major(sb->st_dev) << 20) | minor(sb->st_dev);
	key->ino = (__u64)sb->st_ino;
	return 0;
}

int add_managed_file(const char *file_path)
{
	struct stat sb;
	struct file_key key;
	__u8 value = 1;
	int map_fd;
	int result = -1;

	if (get_file_key(file_path, &sb, &key) != 0)
		return -1;

	if (geteuid() != 0 && geteuid() != sb.st_uid) {
		fprintf(stderr, "Only the file owner or root can manage it: %s\n",
			file_path);
		return -1;
	}

	map_fd = bpf_obj_get(managed_files_path);
	if (map_fd < 0) {
		perror("bpf_obj_get managed_files");
		return -1;
	}

	if (bpf_map_update_elem(map_fd, &key, &value, BPF_ANY) != 0) {
		perror("bpf_map_update_elem managed_files");
	}
	 else {
		result = 0;
	}

	close(map_fd);
	return result;
}

int addRUpdate_acl_record(const char *file_path, const char *name,
			  enum acl_tag tag, __u8 permissions)
{
	struct stat sb;
	struct file_key key;
	struct acl_record record;
	__u32 id;
	__u8 value;
	int files_fd = -1;
	int acl_fd = -1;
	int result = -1;

	if (tag == ACL_USER) {
		struct passwd *pw;

		errno = 0;
		pw = getpwnam(name);
		if (!pw) {
			if (errno == 0)
				fprintf(stderr, "User '%s' not found.\n", name);
			else
				perror("getpwnam");
			return -1;
		}
		id = (__u32)pw->pw_uid;
	} 
	else if (tag == ACL_GROUP) {
		struct group *gr;

		errno = 0;
		gr = getgrnam(name);
		if (!gr) {
			if (errno == 0)
				fprintf(stderr, "Group '%s' not found.\n", name);
			else
				perror("getgrnam");
			return -1;
		}
		id = (__u32)gr->gr_gid;
	} 
	else {
		fprintf(stderr, "Unsupported ACL tag: %d\n", tag);
		return -1;
	}

	if (get_file_key(file_path, &sb, &key) != 0)
		return -1;

	if (geteuid() != 0 && geteuid() != sb.st_uid) {
		fprintf(stderr, "Only the file owner or root can update its ACL: %s\n",
			file_path);
		return -1;
	}

	files_fd = bpf_obj_get(managed_files_path);
	if (files_fd < 0) {
		perror("bpf_obj_get managed_files");
		goto cleanup;
	}

	if (bpf_map_lookup_elem(files_fd, &key, &value) != 0) {
		if (errno == ENOENT)
			fprintf(stderr, "File is not managed by policy: %s\n",
				file_path);
		else
			perror("bpf_map_lookup_elem managed_files");
		goto cleanup;
	}

	acl_fd = bpf_obj_get(acl_records_path);
	if (acl_fd < 0) {
		perror("bpf_obj_get acl_records");
		goto cleanup;
	}

	record.file = key;
	record.id = id;
	record.tag = tag;
	if (bpf_map_update_elem(acl_fd, &record, &permissions, BPF_ANY) != 0) {
		perror("bpf_map_update_elem acl_records");
		goto cleanup;
	}

	result = 0;

cleanup:
	if (acl_fd >= 0)
		close(acl_fd);
	if (files_fd >= 0)
		close(files_fd);
	return result;
}
