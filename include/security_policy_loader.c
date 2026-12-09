#include "file_events.h"
#include <bpf/bpf.h>
#include "security_policy_loader.h"
#include <stdio.h>
#include <sys/stat.h>
#include <pwd.h>
#include <errno.h>
#include "security.skel.h"

#define MAX_LSM_PROGRAMS 3
#define DEFAULT_OBJECT_PATH "build/eBPF_LSM_module.bpf.o"


static const char *event_name(enum File_event_type type)
{
	switch (type) {
	case FILE_EVENT_OPEN:
		return "open";
	case FILE_EVENT_PERMISSION:
		return "permission";
	case FILE_EVENT_MMAP:
		return "mmap";
	default:
		return "unknown";
	}
}

static int handle_event(void *context, void *data, int data_size)
{
	const struct file_event *event = data;
	const char *path;

	(void)context;
	if (data_size < sizeof(*event)) {
		fprintf(stderr, "Received a truncated file event\n");
		return 0;
	}

	path = event->path[0] ? event->path : "<unavailable>";
	printf("time_ns=%llu event=%s uid=%u gid=%u "
	       "comm=%s mask=0x%x path=%s decision=%s\n",
	       event->timestamp_ns, event_name(event->type), event->uid, event->gid, event->comm,
	       event->access_mask, path, event->decision == DECISION_ALLOW ? "allow" : "deny");
	fflush(stdout);
	return 0;
}


static int addRUpdate_acl_record(
    const char *file_path,
    const char *name,
    enum acl_tag tag,
    __u8 permissions
){
	int files_fd = bpf_obj__get(managed_files_path);
	if(files_fd < 0){
		fprinf(stderr, "Failed to open map by path %s\n", managed_files_path);
		return 1;
	}

	int acl_fd = bpf_obj__get(acl_records_path);
	if(acl_fd < 0){
		fprinf(stderr, "Failed to open map by path %s\n", acl_records_path);
		return 1;
	}

	struct stat sb;

    if(stat(file_path, &sb) == -1) {
        perror("stat");
        return 1;
    }

	struct file_key key = {
    .dev = (__u64)sb.st_ino,
    .ino = (__u64)sb.st_dev
	};

	__u64 uid_gid = bpf_get_current_uid_gid();
	__u32 granted_uid = (__u32)uid_gid;
	__u8 value;

	if(granted_uid != (__u32)sb.st_uid){
		fprintf(stderr, "Error: not possible to grant access to the file by current user");
		return 1;
	}

	int err = bpf_map_lookup_elem(files_fd, &key, &value);
	
	if(err == 0){
		fprintf(stderr, "File is not early managed by policy: %s\n", file_path);
		return 1;
	}

	struct passwd *pw;

    errno = 0;

    pw = getpwnam(name);

    if (pw == NULL) {
        if (errno == 0) {
            printf("Error: user '%s' not found.\n", name);
        } else {
            perror("getpwnam");
        }
        return 1;
    }

	struct acl_record  record = {
		.file = key,
		.id = pw->pw_uid,
		.tag = ACL_USER
	};

	if (bpf_map_update_elem(acl_fd, &record, &permissions, BPF_ANY) != 0) {
		perror("bpf_map_update_elem");
		return 1;
	}

	return 0;
}

int main(void){
	struct security_bpf *skel;

	skel = security_bpf__open();

	if(skel){
		fprintf(stderr, "Failed to open BPF skeleton\n");
		return 1;
	}

	int err = security_bpf__load(skel);

	if(err){
		fprintf(stderr, "Failed to load BPF skeleton: %d\n", err);
		security_bpf__destroy(skel);
		return 1;
	}

	err = security_bpf__attach(skel);

	if(err){
		fprintf(stderr, "Failed to activate BPF skeleton: %d\n", err);
		security_bpf__destroy(skel);
		return 1;
	}

	printf("Security module is active\n");

	security_bpf__destroy(skel);

    return 0;
}