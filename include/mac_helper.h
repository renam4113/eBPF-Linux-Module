#ifndef MAC_HELPER_H
#define MAC_HELPER_H

#include "acl_record.h"

#define BASE_USER 1U
#define EXTENDED_USE 2U
#define ROOT_USER 3U

struct mac_access_request{
    __u32 user_uid;
    struct file_key file;
    __u32 requested;
};

bool mac_allows(
    void *users_tag_map,
    void *managed_files_map,
    const struct mac_access_request *request
);

#endif