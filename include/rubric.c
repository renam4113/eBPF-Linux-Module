#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "rubric.h"

bool rubric_allows(
	void *managed_files_map,
	void *users_map,
	const struct rubric_access_request *request
)
{
	struct security_label *file_label;
	struct security_label *subject_label;

	file_label = bpf_map_lookup_elem(managed_files_map, &request->file);
	subject_label = bpf_map_lookup_elem(users_map, &request->uid);
	if (!file_label || !subject_label)
		return false;

    //субъект должен иметь все тематики файла
	if (request->requested & (FILE_MAY_READ | FILE_MAY_EXEC)) {
		if ((subject_label->rubrics & file_label->rubrics) !=
		    file_label->rubrics)
			return false;
	}

	//у субъекта не должно быть тематик, которых нет у файла 
	if (request->requested & FILE_MAY_WRITE) {
		if ((subject_label->rubrics & ~file_label->rubrics) != 0)
			return false;
	}

	return true;
}