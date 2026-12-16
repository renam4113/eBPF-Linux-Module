#ifndef FILE_EVENTS_H
#define FILE_EVENTS_H

#define FILE_EVENT_COMM_LEN 16
#define FILE_EVENT_PATH_LEN 256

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
	unsigned int access_mask;
	enum Decision decision;
	char comm[FILE_EVENT_COMM_LEN];
	char path[FILE_EVENT_PATH_LEN];
};

struct file;
struct linux_binprm;

void submit_file_event(
	void *events_map,
	struct file *file,
	enum File_event_type type,
	unsigned int access_mask,
	enum Decision decision
);

void submit_exec_event(
	void *events_map,
	struct linux_binprm *bprm,
	enum File_event_type type,
	unsigned int access_mask,
	enum Decision decision
);

#endif
