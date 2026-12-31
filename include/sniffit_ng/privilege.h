#ifndef SNIFFIT_NG_PRIVILEGE_H
#define SNIFFIT_NG_PRIVILEGE_H

#include <stdbool.h>
#include <stddef.h>

bool sn_enable_capture_capability(char *error_buffer, size_t error_buffer_size);
bool sn_drop_privileges_to_real_user(char *error_buffer, size_t error_buffer_size);
/* A direct root login has no user to drop to: returns true with a warning in the buffer. */
bool sn_drop_privileges_for_offline(char *error_buffer, size_t error_buffer_size);

#endif
