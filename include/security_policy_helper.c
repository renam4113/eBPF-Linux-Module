#include "security_policy_helper.h"
#include "rubric.h"
#include <bpf/bpf.h>
#include <ctype.h>
#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

const char *managed_files_path = "/sys/fs/bpf/managed_files";
const char *acl_records_path = "/sys/fs/bpf/acl_records";
const char *users_path = "/sys/fs/bpf/users";

static int get_file_key(const char *file_path, struct stat *sb,
			struct file_key *key)
{
	if (stat(file_path, sb) != 0) {
		perror("stat");
		return -1;
	}

	key->dev = (__u64)sb->st_dev;
	key->ino = (__u64)sb->st_ino;
	return 0;
}

int add_managed_file(const char *file_path)
{
	struct stat sb;
	struct file_key key;
	struct security_label value = {
		.confidentiality = 1,
		.rubrics = 0,
	};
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

int updateUserTag(const char *name, __u32 tag)
{
	struct passwd *pw;
	__u32 uid;
	struct security_label label = {
		.confidentiality = tag,
		.rubrics = 0,
	};
	int map_fd;
	int result = -1;

	if (geteuid() != 0) {
		fprintf(stderr, "Only root can update a user tag.\n");
		return -1;
	}

	errno = 0;
	pw = getpwnam(name);
	if (!pw) {
		if (errno == 0)
			fprintf(stderr, "User '%s' not found.\n", name);
		else
			perror("getpwnam");
		return -1;
	}
	uid = (__u32)pw->pw_uid;

	map_fd = bpf_obj_get(users_path);
	if (map_fd < 0) {
		perror("bpf_obj_get users");
		return -1;
	}

	if (bpf_map_lookup_elem(map_fd, &uid, &label) == 0)
		label.confidentiality = tag;

	if (bpf_map_update_elem(map_fd, &uid, &label, BPF_ANY) != 0)
		perror("bpf_map_update_elem users");
	else
		result = 0;

	close(map_fd);
	return result;
}

int updateFileTag(const char *file_path, __u32 tag)
{
	struct stat sb;
	struct file_key key;
	struct security_label label;
	int map_fd;
	int result = -1;

	if (get_file_key(file_path, &sb, &key) != 0)
		return -1;

	if (geteuid() != 0) {
		fprintf(stderr, "Only root can update a file tag: %s\n", file_path);
		return -1;
	}

	map_fd = bpf_obj_get(managed_files_path);
	if (map_fd < 0) {
		perror("bpf_obj_get managed_files");
		return -1;
	}

	if (bpf_map_lookup_elem(map_fd, &key, &label) != 0) {
		if (errno == ENOENT)
			fprintf(stderr, "File is not managed by policy: %s\n",
				file_path);
		else
			perror("bpf_map_lookup_elem managed_files");
		close(map_fd);
		return -1;
	}

	label.confidentiality = tag;
	if (bpf_map_update_elem(map_fd, &key, &label, BPF_ANY) != 0)
		perror("bpf_map_update_elem managed_files");
	else
		result = 0;

	close(map_fd);
	return result;
}

int getUserLabel(const char *name, struct security_label *label)
{
	struct passwd *pw;
	__u32 uid;
	int map_fd;
	int result = -1;

	if (!label)
		return -1;

	errno = 0;
	pw = getpwnam(name);
	if (!pw) {
		if (errno == 0)
			fprintf(stderr, "User '%s' not found.\n", name);
		else
			perror("getpwnam");
		return -1;
	}
	uid = (__u32)pw->pw_uid;

	map_fd = bpf_obj_get(users_path);
	if (map_fd < 0) {
		perror("bpf_obj_get users");
		return -1;
	}

	if (bpf_map_lookup_elem(map_fd, &uid, label) == 0)
		result = 0;
	else {
		if (errno == ENOENT)
			fprintf(stderr, "Security label for user '%s' is not set.\n",
				name);
		else
			perror("bpf_map_lookup_elem users");
	}

	close(map_fd);
	return result;
}

int getFileLabel(const char *file_path, struct security_label *label)
{
	struct stat sb;
	struct file_key key;
	int map_fd;
	int result = -1;

	if (!label)
		return -1;
	if (get_file_key(file_path, &sb, &key) != 0)
		return -1;

	map_fd = bpf_obj_get(managed_files_path);
	if (map_fd < 0) {
		perror("bpf_obj_get managed_files");
		return -1;
	}

	if (bpf_map_lookup_elem(map_fd, &key, label) == 0)
		result = 0;
	else {
		if (errno == ENOENT)
			fprintf(stderr, "File is not managed by policy: %s\n",
				file_path);
		else
			perror("bpf_map_lookup_elem managed_files");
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
	struct security_label value;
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


int set_subject_topics(const char *name, __u64 topics)
{
	struct passwd *pw;
	__u32 uid;
	struct security_label label = {
		.confidentiality = 1,
		.rubrics = topics,
	};
	int fd;
	int result = -1;

	if (geteuid() != 0) {
		fprintf(stderr, "Only root can change subject topics.\n");
		return -1;
	}

	errno = 0;
	pw = getpwnam(name);
	if (!pw) {
		if (errno == 0)
			fprintf(stderr, "User '%s' not found.\n", name);
		else
			perror("getpwnam");
		return -1;
	}
	uid = (__u32)pw->pw_uid;

	fd = bpf_obj_get(users_path);
	if (fd < 0) {
		perror("bpf_obj_get users");
		return -1;
	}

	if (bpf_map_lookup_elem(fd, &uid, &label) == 0)
		label.rubrics = topics;

	if (bpf_map_update_elem(fd, &uid, &label, BPF_ANY) != 0)
		perror("bpf_map_update_elem users");
	else
		result = 0;

	close(fd);
	return result;
}

int set_file_topics(const char *file_path, __u64 topics)
{
	struct stat sb;
	struct file_key key;
	struct security_label label;
	int fd;
	int result = -1;

	if (get_file_key(file_path, &sb, &key) != 0)
		return -1;

	if (geteuid() != 0) {
		fprintf(stderr, "Only root can set file topics: %s\n", file_path);
		return -1;
	}

	fd = bpf_obj_get(managed_files_path);
	if (fd < 0) {
		perror("bpf_obj_get managed_files");
		return -1;
	}

	if (bpf_map_lookup_elem(fd, &key, &label) != 0) {
		if (errno == ENOENT)
			fprintf(stderr, "File is not managed by policy: %s\n",
				file_path);
		else
			perror("bpf_map_lookup_elem managed_files");
		close(fd);
		return -1;
	}

	label.rubrics = topics;
	if (bpf_map_update_elem(fd, &key, &label, BPF_ANY) != 0)
		perror("bpf_map_update_elem managed_files");
	else
		result = 0;

	close(fd);
	return result;
}

int parse_topics(const char *text, __u64 *mask)
{
	char buf[256];
	char *save = NULL;
	char *tok;
	__u64 m = 0;

	if (!text || !mask || text[0] == '\0')
		return -1;


	if (isdigit((unsigned char)text[0]) ||
	    (text[0] == '0' && (text[1] == 'x' || text[1] == 'X'))) {
		char *endp;
		unsigned long long v = strtoull(text, &endp, 0);

		if (endp == text || *endp != '\0')
			return -1;
		*mask = (__u64)v;
		return 0;
	}

	
	if (strlen(text) >= sizeof(buf))
		return -1;
	strncpy(buf, text, sizeof(buf) - 1);
	buf[sizeof(buf) - 1] = '\0';

	for (tok = strtok_r(buf, ",", &save); tok;
	     tok = strtok_r(NULL, ",", &save)) {
		char *end;

		while (isspace((unsigned char)*tok))
			tok++;
		end = tok + strlen(tok);
		while (end > tok && isspace((unsigned char)end[-1]))
			*--end = '\0';

		if (strcmp(tok, "manager") == 0)
			m |= RUBRIC_MANAGER;
		else if (strcmp(tok, "developer") == 0)
			m |= RUBRIC_DEVELOPER;
		else if (strcmp(tok, "admin") == 0)
			m |= RUBRIC_ADMIN;
		else
			return -1;
	}

	*mask = m;
	return 0;
}