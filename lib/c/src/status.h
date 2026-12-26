#ifndef SHY_STATUS_H
#define SHY_STATUS_H

#include "error.h"
#include "shyake.h"

enum shyake_status shy_status(enum shy_err err);

/*
 * The code of SPEC.md §17.1 for a status that has a reason, which goes to
 * cause. Any other status stays as it is. cause may be NULL.
 */
enum shyake_status shy_failure(enum shyake_status  status,
			       enum shyake_status  code,
			       enum shyake_status *cause);

#endif
