#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include "acl_record.h"
#include "security_policy_helper.h"

int main(int argc, char **argv)
{
    if (argc >= 2 && (strcmp(argv[1], "--label-user") == 0 ||
                      strcmp(argv[1], "--label-file") == 0)) {
        bool is_user = strcmp(argv[1], "--label-user") == 0;
        struct security_label label;

        if (argc != 3) {
            fprintf(stderr, "Usage: %s %s <name-or-path>\n",
                    argv[0], is_user ? "--label-user" : "--label-file");
            return 1;
        }
        if (is_user
                ? getUserLabel(argv[2], &label) != 0
                : getFileLabel(argv[2], &label) != 0)
            return EXIT_FAILURE;

        printf("confidentiality=%u rubrics=0x%llx\n",
               label.confidentiality,
               (unsigned long long)label.rubrics);
        return EXIT_SUCCESS;
    }

    if (argc >= 2 && (strcmp(argv[1], "--tag-user") == 0 ||
                      strcmp(argv[1], "--tag-file") == 0)) {
        bool is_user = strcmp(argv[1], "--tag-user") == 0;
        unsigned long tag;
        char *endp;

        if (argc != 4) {
            fprintf(stderr, "Usage: %s %s <name-or-path> <confidentiality>\n",
                    argv[0], is_user ? "--tag-user" : "--tag-file");
            return 1;
        }
        tag = strtoul(argv[3], &endp, 0);
        if (endp == argv[3] || *endp != '\0') {
            fprintf(stderr, "Error: confidentiality must be a number\n");
            return 1;
        }
        return (is_user ? updateUserTag(argv[2], (__u32)tag)
                        : updateFileTag(argv[2], (__u32)tag)) == 0
                   ? EXIT_SUCCESS : EXIT_FAILURE;
    }

    if (argc >= 2 && (strcmp(argv[1], "--topics-user") == 0 ||
                  strcmp(argv[1], "--topics-file") == 0)) {
    bool is_user = strcmp(argv[1], "--topics-user") == 0;
    unsigned long long mask;
    char *endp;

    if (argc != 4) {
        fprintf(stderr, "Usage: %s %s <name-or-path> <mask>\n",
                argv[0], is_user ? "--topics-user" : "--topics-file");
        return 1;
    }
    mask = strtoull(argv[3], &endp, 0);
    if (endp == argv[3] || *endp != '\0') {
        fprintf(stderr, "Error: mask must be a number\n");
        return 1;
    }
    return (is_user ? set_subject_topics(argv[2], (__u64)mask)
                    : set_file_topics(argv[2], (__u64)mask)) == 0
               ? EXIT_SUCCESS : EXIT_FAILURE;
}

    if(argc == 2 && strcmp(argv[1], "--help") == 0) {
        printf("Usage: %s <file> [-G] <name> [-M] <access_vector>\n", argv[0]);
        printf("       %s --label-user <name>\n", argv[0]);
        printf("       %s --label-file <path>\n", argv[0]);
        printf("       %s --tag-user <name> <confidentiality>\n", argv[0]);
        printf("       %s --tag-file <path> <confidentiality>\n", argv[0]);
        printf("       %s --topics-user <name> <rubric_mask>\n", argv[0]);
        printf("       %s --topics-file <path> <rubric_mask>\n", argv[0]);
        printf("  <file>: Path to the file to update policy for\n");
        printf("  -G: Treat <name> as a group name (default: user name)\n");
        printf("  <name>: User name or group name to update policy for\n");
        printf("  -M: Add a new managed file with the policy\n");
        printf("  <access_vector>: Numeric access mask (0-7)\n");
        return 0;
    }

    if(argc < 4) {
        fprintf(stderr, "Usage: %s <file> [-G] <name> [-M] <access_vector>\n", argv[0]);
        return 1;
    }

    const char *file_path = argv[1];
    const char *name;
    const char *access_vector_text;
    enum acl_tag tag = ACL_USER;
    bool should_add_managed_file = false;
    char *end;
    long access_vector;
    int option_index;

    if(file_path[0] == '\0') {
        fprintf(stderr, "Error: file path must not be empty.\n");
        return 1;
    }

    if(strcmp(argv[2], "-G") == 0) {
        tag = ACL_GROUP;
        if(argc < 5) {
            fprintf(stderr, "Error: -G requires a group name and access vector.\n");
            fprintf(stderr, "Usage: %s <file> -G <name> [-M] <access_vector>\n", argv[0]);
            return 1;
        }
        name = argv[3];
        option_index = 4;
    } else {
        if(strcmp(argv[2], "-M") == 0) {
            fprintf(stderr, "Error: -M must follow <name>.\n");
            fprintf(stderr, "Usage: %s <file> [-G] <name> [-M] <access_vector>\n", argv[0]);
            return 1;
        }
        name = argv[2];
        option_index = 3;
    }

    if(name[0] == '\0') {
        fprintf(stderr, "Error: name must not be empty.\n");
        return 1;
    }


    if(option_index < argc && strcmp(argv[option_index], "-M") == 0) {
        should_add_managed_file = true;
        option_index++;
    } else if(option_index < argc && strcmp(argv[option_index], "-G") == 0) {
        fprintf(stderr, "Error: -G must immediately follow the file path.\n");
        return 1;
    }

    if(option_index != argc - 1) {
        fprintf(stderr, "Invalid arguments. Use --help for usage information.\n");
        fprintf(stderr, "Usage: %s <file> [-G] <name> [-M] <access_vector>\n", argv[0]);
        return 1;
    }

    access_vector_text = argv[option_index];
    access_vector = strtol(access_vector_text, &end, 0);
    if(end == access_vector_text || *end != '\0') {
        fprintf(stderr, "Error: access vector must be an integer from 0 to 7.\n");
        return 1;
    }
    if(access_vector < 0 || access_vector > 7) {
        fprintf(stderr, "Error: access vector must be from 0 to 7.\n");
        return 1;
    }

    if(should_add_managed_file && add_managed_file(file_path) != 0) {
        return EXIT_FAILURE;
    }

    if(addRUpdate_acl_record(file_path, name, tag, (__u8)access_vector) != 0) {
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}