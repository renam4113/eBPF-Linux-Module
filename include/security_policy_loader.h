#ifndef MYLIB_H
#define MYLIB_H

#include "acl_record.h"

static void addRUpdate_acl_record(
    const char *file_path,
    const char *name,
    enum acl_tag tag,
    __u8 permissions
);
static void add_managed_file(const char *file_path);
static void load_bpf_program();
static int handle_event(void *context, void *data, int data_size);

#endif