#include "file_events.h"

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
		return "open";
	case FILE_EVENT_PERMISSION:
		return "permission";
	case FILE_EVENT_MMAP:
		return "mmap";
	case FILE_EVENT_EXEC:
		return "exec";
	default:
		return "unknown";
	}
}

static int handle_event(void *context, void *data, size_t data_size)
{
	const struct file_event *event = data;
	const char *path;
	FILE *log_file = context;

	if (data_size < sizeof(*event)) {
		fprintf(stderr, "Received a truncated file event\n");
		return 0;
	}

	if (!log_file) {
		fprintf(stderr, "Event log is not open\n");
		return -EINVAL;
	}

	path = event->path[0] ? event->path : "<unavailable>";
	if (fprintf(log_file, "time_ns=%llu event=%s uid=%u gid=%u "
		    "comm=%s mask=0x%x path=%s decision=%s\n",
		    event->timestamp_ns, event_name(event->type), event->uid,
		    event->gid, event->comm, event->access_mask, path,
		    event->decision == DECISION_ALLOW ? "allow" : "deny") < 0) {
		perror("fprintf event log");
		return -EIO;
	}
	if (fflush(log_file) != 0) {
		perror("fflush event log");
		return -(errno ? errno : EIO);
	}

	return 0;
}

int main(void)
{
	struct eBPF_LSM_module_bpf *skel = NULL;
	struct ring_buffer *events = NULL;
	FILE *log_file = NULL;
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

	log_file = fopen("./bin/module.log", "a");
	if (!log_file) {
		perror("fopen ./bin/module.log");
		return EXIT_FAILURE;
	}

	skel = eBPF_LSM_module_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF skeleton: %s\n",
			strerror(errno));
		goto cleanup;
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
				  handle_event, log_file, NULL);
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
	if (events)
		ring_buffer__free(events);
	if (skel)
		eBPF_LSM_module_bpf__destroy(skel);
	if (log_file && fclose(log_file) != 0) {
		perror("fclose event log");
		result = EXIT_FAILURE;
	}
	return result;
}
