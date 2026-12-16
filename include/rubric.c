#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "rubric.h"

bool rubric_allows(
	void *file_topics_map,
	void *subject_topics_map,
	const struct rubric_access_request *request
)
{
	__u64 file_mask = 0;
	__u64 subject_mask = 0;
	__u64 *value;

	value = bpf_map_lookup_elem(file_topics_map, &request->file);
	if (value)
		file_mask = *value;

	value = bpf_map_lookup_elem(subject_topics_map, &request->uid);
	if (value)
		subject_mask = *value;

    //субъект должен иметь все тематики файла
	if (request->requested & (FILE_MAY_READ | FILE_MAY_EXEC)) {
		if ((subject_mask & file_mask) != file_mask)
			return false;
	}

	//у субъекта не должно быть тематик, которых нет у файла 
	if (request->requested & FILE_MAY_WRITE) {
		if ((subject_mask & ~file_mask) != 0)
			return false;
	}

	return true;
}