#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "mac_helper.h"
#include <bpf/bpf_core_read.h>
#include "security_policy_helper.h"

bool mac_allows(
    void *users_map,
    void *managed_files_map,
    const struct mac_access_request *request
){
    struct file_key file = request->file;
    __u32 uid = request->user_uid;
    __u32 permission = request->requested;

    struct security_label *file_label =
        bpf_map_lookup_elem(managed_files_map, &file);
    if (!file_label)
        return true;

    struct security_label *user_label =
        bpf_map_lookup_elem(users_map, &uid);
    if (!user_label)
        return false;

    if ((permission & FILE_MAY_READ) &&
        user_label->confidentiality < file_label->confidentiality)
        return false;

    if ((permission & FILE_MAY_WRITE) &&
        user_label->confidentiality > file_label->confidentiality)
        return false;

    return true;
}