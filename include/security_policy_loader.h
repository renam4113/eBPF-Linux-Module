#ifndef MYLIB_H
#define MYLIB_H

#include "acl_record.h"

static void addRUpdate_acl_record(
    const char *file_path,
    const char *name,
    enum acl_tag tag,
    __u8 permissions
);
static void remove_acl_record(
    const char *file_path,
    const char *name,
    enum acl_tag tag
);

static void add_managed_file(const char *file_path);
static void load_bpf_program();
static int handle_event(void *context, void *data, int data_size);

extern const char *managed_files_path = "/sys/fs/bpf/managed_files";
extern const char *acl_records_path = "/sys/fs/bpf/acl_records";

#endif