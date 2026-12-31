#include "sniffit_ng/detection_nemesiis.h"

#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static uint16_t read_be16(const uint8_t *bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
}

static bool request_target(const uint8_t *payload, size_t length,
                           const uint8_t **target, size_t *target_length)
{
    size_t first_space = 0U;
    size_t line_end = 0U;

    while (line_end < length && payload[line_end] != '\r' && payload[line_end] != '\n') {
        ++line_end;
    }
    while (first_space < line_end && payload[first_space] != ' ') {
        if (payload[first_space] < 0x21U || payload[first_space] > 0x7eU) {
            return false;
        }
        ++first_space;
    }
    if (first_space == 0U || first_space + 2U >= line_end) {
        return false;
    }
    size_t second_space = first_space + 1U;
    while (second_space < line_end && payload[second_space] != ' ') {
        ++second_space;
    }
    if (second_space == first_space + 1U ||
        line_end - second_space - 1U != 8U ||
        memcmp(payload + second_space + 1U, "HTTP/1.", 7U) != 0 ||
        (payload[second_space + 8U] != '0' && payload[second_space + 8U] != '1')) {
        return false;
    }
    *target = payload + first_space + 1U;
    *target_length = second_space - first_space - 1U;
    return true;
}

static int hex_value(uint8_t byte)
{
    if (byte >= '0' && byte <= '9') {
        return (int)(byte - '0');
    }
    if (byte >= 'A' && byte <= 'F') {
        return (int)(byte - 'A' + 10U);
    }
    if (byte >= 'a' && byte <= 'f') {
        return (int)(byte - 'a' + 10U);
    }
    return -1;
}

static size_t percent_decode_once(const uint8_t *input, size_t input_length,
                                  uint8_t *output, size_t capacity)
{
    size_t used = 0U;

    for (size_t index = 0U; index < input_length; ++index) {
        uint8_t byte = input[index];

        if (byte == '%' && index + 2U < input_length) {
            int high = hex_value(input[index + 1U]);
            int low = hex_value(input[index + 2U]);

            if (high >= 0 && low >= 0) {
                byte = (uint8_t)((unsigned int)high * 16U + (unsigned int)low);
                index += 2U;
            }
        }
        if (used >= capacity) {
            return 0U;
        }
        output[used++] = byte;
    }
    return used;
}

static size_t normalize_separators(const uint8_t *input, size_t length,
                                   uint8_t *output, size_t capacity)
{
    size_t used = 0U;

    for (size_t index = 0U; index < length; ++index) {
        uint8_t byte = input[index];

        if (index + 2U < length && input[index] == 0xe2U &&
            input[index + 1U] == 0x80U) {
            if (input[index + 2U] == 0x9cU || input[index + 2U] == 0x9dU) {
                byte = '\"';
                index += 2U;
            } else if (input[index + 2U] == 0xa8U) {
                byte = '\n';
                index += 2U;
            }
        } else if (index + 5U < length && input[index] == '&' &&
                   input[index + 1U] == '#') {
            size_t end = index + 2U;
            unsigned long value = 0U;

            while (end < length && input[end] >= '0' && input[end] <= '9') {
                value = value * 10U + (unsigned long)(input[end] - '0');
                ++end;
            }
            if (end < length && input[end] == ';' &&
                (value == 0x201cU || value == 0x201dU || value == 0x2028U)) {
                byte = value == 0x2028U ? (uint8_t)'\n' : (uint8_t)'\"';
                index = end;
            }
        } else if (byte == '\\') {
            byte = '/';
        } else if (byte >= 'A' && byte <= 'Z') {
            byte = (uint8_t)(byte - 'A' + 'a');
        }
        if (used >= capacity) {
            return 0U;
        }
        output[used++] = byte;
    }
    return used;
}

static bool contains(const uint8_t *input, size_t length, const char *needle)
{
    size_t needle_length = strlen(needle);

    if (needle_length == 0U || needle_length > length) {
        return false;
    }
    for (size_t offset = 0U; offset + needle_length <= length; ++offset) {
        if (memcmp(input + offset, needle, needle_length) == 0) {
            return true;
        }
    }
    return false;
}

static bool has_repeated_traversal(const uint8_t *input, size_t length)
{
    return contains(input, length, "/.../") ||
           contains(input, length, "../../") ||
           contains(input, length, "/../") ||
           contains(input, length, "....//");
}

static bool cookie_less_path(const uint8_t *input, size_t length)
{
    return contains(input, length, "/(x(") || contains(input, length, "/(a(");
}

static struct sn_nemesiis_result score(const uint8_t *target, size_t length)
{
    uint8_t decoded[SN_NEMESIIS_TARGET_CAPACITY];
    uint8_t normalized[SN_NEMESIIS_TARGET_CAPACITY];
    const uint8_t *current = target;
    size_t current_length = length;
    unsigned int evidence = SN_NEMESIIS_EVIDENCE_NONE;
    struct sn_nemesiis_result result = {0};

    if (length == 0U || length >= sizeof(decoded)) {
        return result;
    }
    for (unsigned int pass = 0U; pass < 4U; ++pass) {
        size_t next_length = percent_decode_once(current, current_length,
                                                 decoded, sizeof(decoded));
        bool changed = next_length != current_length ||
                       memcmp(current, decoded, next_length) != 0;

        if (next_length == 0U) {
            return result;
        }
        current = decoded;
        current_length = next_length;
        if (!changed) {
            break;
        }
    }
    current_length = normalize_separators(current, current_length,
                                          normalized, sizeof(normalized));
    if (current_length == 0U) {
        return result;
    }

    if (contains(normalized, current_length, "\"\n" ) ||
        contains(normalized, current_length, "\n\"")) {
        evidence |= SN_NEMESIIS_EVIDENCE_UNICODE_BREAKOUT;
    }
    if (has_repeated_traversal(normalized, current_length)) {
        evidence |= SN_NEMESIIS_EVIDENCE_TRAVERSAL;
    }
    if (contains(normalized, current_length, "winsxs") &&
        contains(normalized, current_length, "aspnet_webadmin") &&
        contains(normalized, current_length, "default.aspx")) {
        evidence |= SN_NEMESIIS_EVIDENCE_CARRIER;
    }
    if (contains(normalized, current_length, "shared+sub+new") ||
        contains(normalized, current_length, "shared sub new") ||
        contains(normalized, current_length, "httpcontext.current.response") ||
        contains(normalized, current_length, "#if+p=0") ||
        contains(normalized, current_length, "sub+r(__ctrl)")) {
        evidence |= SN_NEMESIIS_EVIDENCE_CODE_INJECTION;
    }
    if (contains(normalized, current_length, "nemesiis-rce") ||
        (contains(normalized, current_length, "x-nemesiis") &&
         contains(normalized, current_length, "machinename"))) {
        evidence |= SN_NEMESIIS_EVIDENCE_PUBLIC_POC;
    }
    if (cookie_less_path(normalized, current_length)) {
        evidence |= SN_NEMESIIS_EVIDENCE_COOKEILESS_PATH;
    }

    result.evidence = evidence;
    if ((evidence & SN_NEMESIIS_EVIDENCE_PUBLIC_POC) != 0U ||
        ((evidence & SN_NEMESIIS_EVIDENCE_UNICODE_BREAKOUT) != 0U &&
         (evidence & (SN_NEMESIIS_EVIDENCE_TRAVERSAL |
                     SN_NEMESIIS_EVIDENCE_CARRIER)) != 0U) ||
        ((evidence & SN_NEMESIIS_EVIDENCE_CODE_INJECTION) != 0U &&
         (evidence & SN_NEMESIIS_EVIDENCE_CARRIER) != 0U)) {
        result.confidence = SN_NEMESIIS_ATTEMPT;
    } else if (evidence != SN_NEMESIIS_EVIDENCE_NONE) {
        result.confidence = SN_NEMESIIS_SUSPICIOUS;
    }
    return result;
}

struct sn_nemesiis_result sn_nemesiis_detect_tcp(uint16_t source_port,
                                                 uint16_t destination_port,
                                                 const uint8_t *payload,
                                                 size_t payload_length)
{
    struct sn_nemesiis_result result = {0};
    const uint8_t *target;
    size_t target_length;

    if (payload == NULL || payload_length == 0U) {
        return result;
    }
    if (source_port != 80U && destination_port != 80U &&
        source_port != 443U && destination_port != 443U) {
        return result;
    }
    if (!request_target(payload, payload_length, &target, &target_length)) {
        result.tls_opaque = source_port == 443U || destination_port == 443U;
        return result;
    }
    return score(target, target_length);
}

struct sn_nemesiis_result sn_nemesiis_detect(const struct sn_packet_view *packet)
{
    struct sn_nemesiis_result result = {0};

    if (packet == NULL || packet->protocol != 6U ||
        packet->fragment_offset != 0U || !packet->transport_header_present ||
        packet->transport == NULL || packet->transport_length < 4U) {
        return result;
    }
    return sn_nemesiis_detect_tcp(read_be16(packet->transport),
                                  read_be16(packet->transport + 2U),
                                  packet->payload, packet->payload_length);
}

const char *sn_nemesiis_confidence_name(enum sn_nemesiis_confidence confidence)
{
    switch (confidence) {
    case SN_NEMESIIS_SUSPICIOUS:
        return "suspicious";
    case SN_NEMESIIS_ATTEMPT:
        return "attempt";
    default:
        return "none";
    }
}
