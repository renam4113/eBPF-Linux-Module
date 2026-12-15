#ifndef SECURITY_POLICY_HELPER_H
#define SECURITY_POLICY_HELPER_H

#include "acl_record.h"

extern const char *managed_files_path;
extern const char *acl_records_path;

int addRUpdate_acl_record(
    const char *file_path,
    const char *name,
    enum acl_tag tag,
    __u8 permissions
);
int add_managed_file(const char *file_path);

#endif