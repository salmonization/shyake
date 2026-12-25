#ifndef SHY_STATUS_H
#define SHY_STATUS_H

#include "error.h"
#include "shyake.h"

/* The public status of an error in the cryptographic layer. */
enum shyake_status shy_status(enum shy_err err);

#endif
