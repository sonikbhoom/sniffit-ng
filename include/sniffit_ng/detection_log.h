#ifndef SNIFFIT_NG_DETECTION_LOG_H
#define SNIFFIT_NG_DETECTION_LOG_H

#include "sniffit_ng/capture.h"

#include <stdbool.h>
#include <stddef.h>

#define SN_DETECTION_LOG_DEFAULT_MAX_BYTES (10UL * 1024UL * 1024UL)
#define SN_DETECTION_LOG_DEFAULT_KEEP 7U

struct sn_detection_log;

struct sn_detection_log *sn_detection_log_open(const char *path,
                                                unsigned long max_bytes,
                                                unsigned int keep,
                                                char *error,
                                                size_t error_capacity);

bool sn_detection_log_observe_nemesiis(struct sn_detection_log *log,
                                       const struct sn_capture_packet *packet);

bool sn_detection_log_close(struct sn_detection_log *log);

#endif
