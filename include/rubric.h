#ifndef RUBRIC_H
#define RUBRIC_H

#include "acl_record.h"

/* Именованные рубрики (тематики). Каждая — отдельный бит в __u64. */
#define RUBRIC_MANAGER 0x1
#define RUBRIC_DEVELOPER 0x2
#define RUBRIC_ADMIN 0x4

struct rubric_access_request {
	struct file_key file;
	__u32 uid;
	__u32 requested;
};

bool rubric_allows(
	void *file_topics_map,
	void *subject_topics_map,
	const struct rubric_access_request *request
);

#endif