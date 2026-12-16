#include "file_event.h"
#include <bpf/libbpf.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "security.skel.h"

static volatile sig_atomic_t stopping;

static void handle_signal(int signal_number)
{
	(void)signal_number;
	stopping = 1;
}

static const char *event_name(enum File_event_type type)
{
	switch (type) {
	case FILE_EVENT_OPEN:
		return "lsm/file_open";
	case FILE_EVENT_PERMISSION:
		return "lsm/file_permission";
	case FILE_EVENT_MMAP:
		return "lsm/mmap_file";
	case FILE_EVENT_EXEC:
		return "lsm/bprm_check_security";
	default:
		return "unknown";
	}
}

static int handle_event(void *context, void *data, size_t data_size)
{
	const struct file_event *event = data;
	const char *path;

	(void)context;
	if (data_size < sizeof(*event)) {
		fprintf(stderr, "Received a truncated file event\n");
		return 0;
	}

	path = event->path[0] ? event->path : "<unavailable>";
	printf("time_ns=%llu lsm=%s uid=%u gid=%u "
	       "process=%s path=%s access=%s decision=%s reason=\"%s\"\n",
	       event->timestamp_ns, event_name(event->type), event->uid,
	       event->gid, event->comm, path, event->requested_access,
	       event->decision == DECISION_ALLOW ? "ALLOW" : "DENY",
	       event->reason);
	fflush(stdout);
	return 0;
}

int main(void)
{
	struct eBPF_LSM_module_bpf *skel;
	struct ring_buffer *events = NULL;
	struct sigaction action = {
		.sa_handler = handle_signal,
	};
	int result = EXIT_FAILURE;
	int err;

	sigemptyset(&action.sa_mask);
	if (sigaction(SIGINT, &action, NULL) != 0 ||
	    sigaction(SIGTERM, &action, NULL) != 0) {
		perror("sigaction");
		return EXIT_FAILURE;
	}

	skel = eBPF_LSM_module_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF skeleton: %s\n",
			strerror(errno));
		return EXIT_FAILURE;
	}

	err = eBPF_LSM_module_bpf__load(skel);
	if (err) {
		fprintf(stderr, "Failed to load BPF skeleton: %s\n",
			strerror(-err));
		goto cleanup;
	}

	err = eBPF_LSM_module_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to attach BPF programs: %s\n",
			strerror(-err));
		goto cleanup;
	}

	events = ring_buffer__new(bpf_map__fd(skel->maps.events),
				  handle_event, NULL, NULL);
	if (!events) {
		fprintf(stderr, "Failed to create event ring buffer: %s\n",
			strerror(errno));
		goto cleanup;
	}

	printf("Security module is active. Press Ctrl-C to stop.\n");
	result = EXIT_SUCCESS;
	while (!stopping) {
		err = ring_buffer__poll(events, 1000);
		if (err == -EINTR)
			continue;
		if (err < 0) {
			fprintf(stderr, "Failed to poll event ring buffer: %s\n",
				strerror(-err));
			result = EXIT_FAILURE;
			break;
		}
	}

cleanup:
	ring_buffer__free(events);
	eBPF_LSM_module_bpf__destroy(skel);
	return result;
}
