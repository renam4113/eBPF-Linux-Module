#include "vmlinux.h"
#include "file_event.h"
#include "acl_record.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

static __always_inline struct file_event *reserve_event(
	void *events_map,
	enum File_event_type type,
	const struct file_event_request *request,
	enum Decision decision
)
{
	struct file_event *event;
	__u64 uid_gid;
	int first = 1;
	int access_len = 0;
	unsigned int access_mask =
		request ? request->access_mask : 0;
	const char *reason =
		request ? request->reason : "";

	event = bpf_ringbuf_reserve(events_map, sizeof(*event), 0);
	if (!event)
		return NULL;

	__builtin_memset(event, 0, sizeof(*event));
	event->timestamp_ns = bpf_ktime_get_ns();
	uid_gid = bpf_get_current_uid_gid();
	event->uid = (__u32)uid_gid;
	event->gid = uid_gid >> 32;
	event->type = type;
	event->decision = decision;
	bpf_get_current_comm(event->comm, sizeof(event->comm));

	if (access_mask & FILE_MAY_READ) {
		__builtin_memcpy(event->requested_access + access_len, "read", 4);
		access_len += 4;
		first = 0;
	}
	if (access_mask & FILE_MAY_WRITE) {
		if (!first) {
			__builtin_memcpy(event->requested_access + access_len, "/", 1);
			access_len++;
		}
		__builtin_memcpy(event->requested_access + access_len, "write", 5);
		access_len += 5;
		first = 0;
	}
	if (access_mask & FILE_MAY_EXEC) {
		if (!first) {
			__builtin_memcpy(event->requested_access + access_len, "/", 1);
			access_len++;
		}
		__builtin_memcpy(event->requested_access + access_len, "execute", 7);
		access_len += 7;
	}

	if (reason)
		bpf_probe_read_kernel_str(event->reason, sizeof(event->reason),
					  reason);

	return event;
}

void submit_file_event(
	void *events_map,
	struct file *file,
	enum File_event_type type,
	const struct file_event_request *request,
	enum Decision decision
)
{
	struct file_event *event;
	char path[FILE_EVENT_PATH_LEN] = {};
	long path_len;

	event = reserve_event(events_map, type, request, decision);
	if (!event)
		return;

	path_len = bpf_d_path(&file->f_path, path, sizeof(path));
	if (path_len >= 0)
		__builtin_memcpy(event->path, path, sizeof(path));

	bpf_ringbuf_submit(event, 0);
}

void submit_exec_event(
	void *events_map,
	struct linux_binprm *bprm,
	enum File_event_type type,
	const struct file_event_request *request,
	enum Decision decision
)
{
	struct file_event *event;
	char path[FILE_EVENT_PATH_LEN] = {};

	event = reserve_event(events_map, type, request, decision);
	if (!event)
		return;

	if (BPF_CORE_READ_STR_INTO(path, bprm, filename) > 0)
		__builtin_memcpy(event->path, path, sizeof(path));

	bpf_ringbuf_submit(event, 0);
}
