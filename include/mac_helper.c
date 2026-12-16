#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "mac_helper.h"
#include <bpf/bpf_core_read.h>
#include "security_policy_helper.h"

bool mac_allows(
    void *users_tag_map,
    void *managed_files_map,
    const struct mac_access_request *request
){
    struct file_key file = request->file;
    __u32 uid = request->user_uid;
    __u32 permission = request->requested;

    __u32 *file_tag = bpf_map_lookup_elem(managed_files_map, &file);
    if (!file_tag)
        return true;

    __u32 *user_tag = bpf_map_lookup_elem(users_tag_map, &uid);
    if (!user_tag)
        return false;

    if ((permission & FILE_MAY_READ) && *user_tag < *file_tag)
        return false;

    if ((permission & FILE_MAY_WRITE) && *user_tag > *file_tag)
        return false;

    return true;
}