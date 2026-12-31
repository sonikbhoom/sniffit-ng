#include "sniffit_ng/payload_log.h"

#include "sniffit_ng/packet.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct sn_payload_log {
    FILE *stream;
};

static void copy_error(char *destination, size_t capacity, const char *message)
{
    if (destination != NULL && capacity > 0U) {
        (void)snprintf(destination, capacity, "%s", message != NULL ? message : "");
    }
}

bool sn_capture_recording_confirm(FILE *input, FILE *output)
{
    char response[96];
    char *newline;

    if (input == NULL || output == NULL) {
        return false;
    }
        fputs("WARNING: Capture recording can retain complete packets, including credentials, personal information, and confidential communications.\n"
            "Only record traffic you own or are explicitly authorized to inspect. Obtain required consent,\n"
            "minimize collection, protect the output file, and delete it according to your retention policy.\n"
          "To continue, type exactly:\n"
          SN_PAYLOAD_ACK_PHRASE "\n> ", output);
    if (fflush(output) != 0 || fgets(response, sizeof(response), input) == NULL) {
        return false;
    }
    newline = strchr(response, '\n');
    if (newline == NULL) {
        return false;
    }
    *newline = '\0';
    if (newline > response && newline[-1] == '\r') {
        newline[-1] = '\0';
    }
    return strcmp(response, SN_PAYLOAD_ACK_PHRASE) == 0;
}

struct sn_payload_log *sn_payload_log_open(
    const char *path,
    char *error_buffer,
    size_t error_buffer_size)
{
    struct sn_payload_log *log;
    int descriptor;

    if (path == NULL || path[0] == '\0') {
        copy_error(error_buffer, error_buffer_size, "payload log path must not be empty");
        return NULL;
    }
    descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                      S_IRUSR | S_IWUSR);
    if (descriptor < 0) {
        copy_error(error_buffer, error_buffer_size, strerror(errno));
        return NULL;
    }
    if (fchmod(descriptor, S_IRUSR | S_IWUSR) != 0) {
        int saved_errno = errno;
        close(descriptor);
        unlink(path);
        copy_error(error_buffer, error_buffer_size, strerror(saved_errno));
        return NULL;
    }

    log = calloc(1U, sizeof(*log));
    if (log == NULL) {
        close(descriptor);
        unlink(path);
        copy_error(error_buffer, error_buffer_size, "out of memory opening payload log");
        return NULL;
    }
    log->stream = fdopen(descriptor, "w");
    if (log->stream == NULL) {
        int saved_errno = errno;
        close(descriptor);
        unlink(path);
        free(log);
        copy_error(error_buffer, error_buffer_size, strerror(saved_errno));
        return NULL;
    }
    if (fputs("# Sniffit NG payload log; fields are followed by hex-encoded payload bytes\n",
              log->stream) == EOF || fflush(log->stream) != 0) {
        int saved_errno = errno;
        fclose(log->stream);
        unlink(path);
        free(log);
        copy_error(error_buffer, error_buffer_size, strerror(saved_errno));
        return NULL;
    }
    copy_error(error_buffer, error_buffer_size, "");
    return log;
}

static const char *protocol_name(uint8_t protocol)
{
    switch (protocol) {
    case 6U:
        return "TCP";
    case 17U:
        return "UDP";
    case 1U:
        return "ICMP";
    case 58U:
        return "ICMPv6";
    default:
        return "IP";
    }
}

bool sn_payload_log_write_packet(
    struct sn_payload_log *log,
    const struct sn_capture_packet *packet)
{
    struct sn_packet_view view;
    struct sn_ipv6_packet_view ipv6_view;
    char source[INET6_ADDRSTRLEN];
    char destination[INET6_ADDRSTRLEN];
    const uint8_t *payload;
    size_t payload_length;
    uint16_t source_port = 0U;
    uint16_t destination_port = 0U;
    uint8_t protocol;
    bool ipv6 = false;

    if (log == NULL || log->stream == NULL || packet == NULL || packet->data == NULL) {
        return false;
    }
    if (packet->timestamp.tv_usec < 0 || packet->timestamp.tv_usec >= 1000000) {
        return true;
    }
    if (sn_packet_parse_link_ipv4(packet->data, packet->captured_length,
                                  packet->link_type, &view) == SN_PACKET_OK) {
        protocol = view.protocol;
        payload = view.payload;
        payload_length = view.payload_length;
        if ((protocol == 6U || protocol == 17U) &&
            view.transport_header_present && view.transport_length >= 4U) {
            source_port = (uint16_t)(((uint16_t)view.transport[0] << 8) | view.transport[1]);
            destination_port = (uint16_t)(((uint16_t)view.transport[2] << 8) | view.transport[3]);
        }
    } else if (sn_packet_parse_link_ipv6(packet->data, packet->captured_length,
                                         packet->link_type, &ipv6_view) == SN_PACKET_OK) {
        ipv6 = true;
        protocol = ipv6_view.next_header;
        payload = ipv6_view.payload;
        payload_length = ipv6_view.payload_length;
        source_port = ipv6_view.source_port;
        destination_port = ipv6_view.destination_port;
    } else {
        return true;
    }
    if (payload_length == 0U) {
        return true;
    }
    if (inet_ntop(ipv6 ? AF_INET6 : AF_INET,
                  ipv6 ? ipv6_view.source_ipv6 : view.source_ipv4,
                  source, sizeof(source)) == NULL ||
        inet_ntop(ipv6 ? AF_INET6 : AF_INET,
                  ipv6 ? ipv6_view.destination_ipv6 : view.destination_ipv4,
                  destination, sizeof(destination)) == NULL) {
        return false;
    }

    if (fprintf(log->stream, "%lld.%06ld %s %s%s%s:%u -> %s%s%s:%u payload=%zu hex=",
                (long long)packet->timestamp.tv_sec,
                (long)packet->timestamp.tv_usec,
                protocol_name(protocol),
                ipv6 ? "[" : "", source, ipv6 ? "]" : "", source_port,
                ipv6 ? "[" : "", destination, ipv6 ? "]" : "", destination_port,
                payload_length) < 0) {
        return false;
    }
    for (size_t index = 0U; index < payload_length; ++index) {
        if (fprintf(log->stream, "%02x", (unsigned int)payload[index]) < 0) {
            return false;
        }
    }
    return fputc('\n', log->stream) != EOF && fflush(log->stream) == 0;
}

bool sn_payload_log_close(struct sn_payload_log *log)
{
    bool success;

    if (log == NULL) {
        return true;
    }
    success = log->stream == NULL || fclose(log->stream) == 0;
    free(log);
    return success;
}
