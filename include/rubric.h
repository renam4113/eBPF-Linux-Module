#ifndef RUBRIC_H
#define RUBRIC_H

#include "acl_record.h"

struct rubric_access_request {
	struct file_key file;
	__u32 uid;
	__u32 requested;
};

bool rubric_allows(
	void *managed_files_map,
	void *users_map,
	const struct rubric_access_request *request
);

#endif