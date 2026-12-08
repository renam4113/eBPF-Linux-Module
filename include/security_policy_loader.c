#include "file_events.h"
#include <bpf/libbpf.h>
#include "security_policy_loader.h"
#include <stdio.h>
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


static void addRUpdate_acl_record(
    const char *file_path,
    const char *name,
    enum acl_tag tag,
    __u8 permissions
){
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