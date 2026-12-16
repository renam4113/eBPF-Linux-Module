#ifndef RUBRIC_H
#define RUBRIC_H

#include "acl_record.h"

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