#ifndef FILE_EVENTS_H
#define FILE_EVENTS_H

#define FILE_EVENT_COMM_LEN 16
#define FILE_EVENT_PATH_LEN 256
#define FILE_EVENT_ACCESS_LEN 32
#define FILE_EVENT_REASON_LEN 128

enum File_event_type {
	FILE_EVENT_OPEN = 1,
	FILE_EVENT_PERMISSION = 2,
	FILE_EVENT_MMAP = 3,
	FILE_EVENT_EXEC = 4
};

enum Decision {
	DECISION_ALLOW = 1,
	DECISION_DENY = 2,
};

struct file_event {
	unsigned long long timestamp_ns;
	unsigned int uid;
	unsigned int gid;
	enum File_event_type type;
	enum Decision decision;
	char comm[FILE_EVENT_COMM_LEN];
	char path[FILE_EVENT_PATH_LEN];
	char requested_access[FILE_EVENT_ACCESS_LEN];
	char reason[FILE_EVENT_REASON_LEN];
};

struct file_event_request {
	unsigned int access_mask;
	const char *reason;
};

#define FILE_EVENT_REQUEST(mask, reason_text) \
	(&(struct file_event_request){ \
		.access_mask = (mask), \
		.reason = (reason_text), \
	})

struct file;
struct linux_binprm;

void submit_file_event(
	void *events_map,
	struct file *file,
	enum File_event_type type,
	const struct file_event_request *request,
	enum Decision decision
);

void submit_exec_event(
	void *events_map,
	struct linux_binprm *bprm,
	enum File_event_type type,
	const struct file_event_request *request,
	enum Decision decision
);

#endif
