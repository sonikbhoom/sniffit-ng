#ifndef SNIFFIT_NG_DETECTION_NEMESIIS_H
#define SNIFFIT_NG_DETECTION_NEMESIIS_H

#include "sniffit_ng/packet.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SN_NEMESIIS_TARGET_CAPACITY 4096U

enum sn_nemesiis_confidence {
    SN_NEMESIIS_NONE = 0,
    SN_NEMESIIS_SUSPICIOUS,
    SN_NEMESIIS_ATTEMPT
};

enum sn_nemesiis_evidence {
    SN_NEMESIIS_EVIDENCE_NONE = 0U,
    SN_NEMESIIS_EVIDENCE_UNICODE_BREAKOUT = 1U << 0U,
    SN_NEMESIIS_EVIDENCE_TRAVERSAL = 1U << 1U,
    SN_NEMESIIS_EVIDENCE_CARRIER = 1U << 2U,
    SN_NEMESIIS_EVIDENCE_CODE_INJECTION = 1U << 3U,
    SN_NEMESIIS_EVIDENCE_PUBLIC_POC = 1U << 4U,
    SN_NEMESIIS_EVIDENCE_COOKEILESS_PATH = 1U << 5U,
};

struct sn_nemesiis_result {
    enum sn_nemesiis_confidence confidence;
    unsigned int evidence;
    bool tls_opaque;
};

struct sn_nemesiis_result sn_nemesiis_detect(const struct sn_packet_view *packet);

/* For callers that have already located the TCP payload, whatever the IP version. */
struct sn_nemesiis_result sn_nemesiis_detect_tcp(uint16_t source_port,
                                                 uint16_t destination_port,
                                                 const uint8_t *payload,
                                                 size_t payload_length);

const char *sn_nemesiis_confidence_name(enum sn_nemesiis_confidence confidence);

#endif
