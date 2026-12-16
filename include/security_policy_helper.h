#ifndef SECURITY_POLICY_HELPER_H
#define SECURITY_POLICY_HELPER_H

#include "acl_record.h"

extern const char *managed_files_path;
extern const char *acl_records_path;
extern const char *users_path;

int set_subject_topics(const char *name, __u64 topics);
int set_file_topics(const char *file_path, __u64 topics);


int addRUpdate_acl_record(
    const char *file_path,
    const char *name,
    enum acl_tag tag,
    __u8 permissions
);

int updateUserTag(
    const char *name,
    __u32 tag
);

int updateFileTag(
    const char *file_path,
    __u32 tag
);

int getUserLabel(
    const char *name,
    struct security_label *label
);

int getFileLabel(
    const char *file_path,
    struct security_label *label
);

int add_managed_file(const char *file_path);

#endif