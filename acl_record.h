#ifndef ACL_RECORD_H
#define ACL_RECORD_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif


enum acl_tag{
    ACL_USER_OBJ = 0,
    ACL_USER = 1,
    ACL_GROUP_OBJ = 2,
    ACL_GROUP = 3,
    ACL_MASK = 4,
    ACL_OTHER = 5
};


struct file_key {
    __u64 dev;
    __u64 ino;
};

struct acl_record{
    struct file_key file;
    __u32 id;
    enum acl_tag tag;
};

#endif