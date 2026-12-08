#include "file_events.h"

#include <bpf/libbpf.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>

#define MAX_LSM_PROGRAMS 3
#define DEFAULT_OBJECT_PATH "build/eBPF_LSM_module.bpf.o"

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
	printf("time_ns=%llu event=%s uid=%u gid=%u "
	       "comm=%s mask=0x%x path=%s decision=%s\n",
	       event->timestamp_ns, event_name(event->type), event->uid, event->gid, event->comm,
	       event->access_mask, path, event->decision == DECISION_ALLOW ? "allow" : "deny");
	fflush(stdout);
	return 0;
}

int main(int argc, char **argv)
{
	const char *object_path = DEFAULT_OBJECT_PATH;
	struct bpf_object *object = NULL;
	struct bpf_program *program;
	struct bpf_map *event_map;
	struct bpf_link *links[MAX_LSM_PROGRAMS] = {0};
	struct ring_buffer *ring = NULL;
	struct sigaction action = {0};
	size_t link_count = 0;
	int error = 0;

	if (argc > 2) {
		fprintf(stderr, "Usage: %s [BPF_OBJECT]\n", argv[0]);
		return 2;
	}
	if (argc == 2)
		object_path = argv[1];

	libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

	object = bpf_object__open_file(object_path, NULL);
	error = libbpf_get_error(object);
	if (error) {
		object = NULL;
		fprintf(stderr, "Could not open %s: %s\n",
			object_path, strerror(-error));
		goto cleanup;
	}

	error = bpf_object__load(object);
	if (error) {
		fprintf(stderr, "Could not load BPF object: %s\n",
			strerror(-error));
		goto cleanup;
	}

	event_map = bpf_object__find_map_by_name(object, "events");
	if (!event_map) {
		fprintf(stderr, "BPF object does not contain the events map\n");
		error = -ENOENT;
		goto cleanup;
	}

	bpf_object__for_each_program(program, object) {
		struct bpf_link *link;

		if (link_count == MAX_LSM_PROGRAMS) {
			fprintf(stderr, "Too many LSM programs in BPF object\n");
			error = -E2BIG;
			goto cleanup;
		}

		link = bpf_program__attach(program);
		error = libbpf_get_error(link);
		if (error) {
			fprintf(stderr, "Could not attach %s: %s\n",
				bpf_program__name(program), strerror(-error));
			goto cleanup;
		}
		links[link_count++] = link;
	}

	ring = ring_buffer__new(bpf_map__fd(event_map), handle_event, NULL, NULL);
	error = libbpf_get_error(ring);
	if (error) {
		ring = NULL;
		fprintf(stderr, "Could not create event ring buffer: %s\n",
			strerror(-error));
		goto cleanup;
	}

	action.sa_handler = handle_signal;
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGINT, &action, NULL) < 0 ||
	    sigaction(SIGTERM, &action, NULL) < 0) {
		error = -errno;
		fprintf(stderr, "Could not install signal handlers: %s\n",
			strerror(errno));
		goto cleanup;
	}

	fprintf(stderr, "Monitoring file open, permission, and mmap events; "
		"press Ctrl-C to stop\n");
	while (!stopping) {
		error = ring_buffer__poll(ring, 250);
		if (error == -EINTR) {
			error = 0;
			continue;
		}
		if (error < 0) {
			fprintf(stderr, "Error while reading events: %s\n",
				strerror(-error));
			goto cleanup;
		}
	}
	error = 0;

cleanup:
	ring_buffer__free(ring);
	while (link_count > 0)
		bpf_link__destroy(links[--link_count]);
	bpf_object__close(object);
	return error ? 1 : 0;
}
