#include "vmlinux.h"
#include "file_event.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

static __always_inline struct file_event *reserve_event(
	void *events_map,
	enum File_event_type type,
	unsigned int access_mask,
	enum Decision decision
)
{
	struct file_event *event;
	__u64 uid_gid;

	event = bpf_ringbuf_reserve(events_map, sizeof(*event), 0);
	if (!event)
		return NULL;

	__builtin_memset(event, 0, sizeof(*event));
	event->timestamp_ns = bpf_ktime_get_ns();
	uid_gid = bpf_get_current_uid_gid();
	event->uid = (__u32)uid_gid;
	event->gid = uid_gid >> 32;
	event->type = type;
	event->access_mask = access_mask;
	event->decision = decision;
	bpf_get_current_comm(event->comm, sizeof(event->comm));

	return event;
}

void submit_file_event(
	void *events_map,
	struct file *file,
	enum File_event_type type,
	unsigned int access_mask,
	enum Decision decision
)
{
	struct file_event *event;
	char path[FILE_EVENT_PATH_LEN] = {};
	long path_len;

	event = reserve_event(events_map, type, access_mask, decision);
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
	unsigned int access_mask,
	enum Decision decision
)
{
	struct file_event *event;
	char path[FILE_EVENT_PATH_LEN] = {};

	event = reserve_event(events_map, type, access_mask, decision);
	if (!event)
		return;

	if (BPF_CORE_READ_STR_INTO(path, bprm, filename) > 0)
		__builtin_memcpy(event->path, path, sizeof(path));

	bpf_ringbuf_submit(event, 0);
}
