#include "sniffit_ng/ipv6_reassembly.h"

#include <assert.h>
#include <string.h>

int main(void)
{
    struct sn_ipv6_reassembly_table table;
    struct sn_ipv6_reassembled_packet completed;
    uint8_t source[16] = {0};
    uint8_t destination[16] = {0};
    uint8_t first[8] = {0, 17, 0, 53, 0, 8, 0, 1};
    uint8_t final[8] = {0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4};

    source[0] = 0x20;
    destination[0] = 0x20;
    sn_ipv6_reassembly_init(&table);

    assert(sn_ipv6_reassembly_add(&table, source, destination, 1234U, 17U,
                                  8U, false, final, sizeof(final), 100U,
                                  &completed) == SN_IPV6_REASSEMBLY_PENDING);
    assert(sn_ipv6_reassembly_add(&table, source, destination, 1234U, 17U,
                                  0U, true, first, sizeof(first), 101U,
                                  &completed) == SN_IPV6_REASSEMBLY_COMPLETE);
    assert(completed.payload_length == 16U);
    assert(completed.terminal_next_header == 17U);
    assert(memcmp(completed.payload, first, sizeof(first)) == 0);
    assert(memcmp(completed.payload + 8U, final, sizeof(final)) == 0);

    assert(sn_ipv6_reassembly_add(&table, source, destination, 1234U, 17U,
                                  0U, true, first, sizeof(first), 102U,
                                  &completed) == SN_IPV6_REASSEMBLY_COMPLETE);

    {
        uint8_t conflict[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        sn_ipv6_reassembly_clear(&table);
        assert(sn_ipv6_reassembly_add(&table, source, destination, 99U, 17U,
                                      0U, true, first, sizeof(first), 200U,
                                      &completed) == SN_IPV6_REASSEMBLY_PENDING);
        assert(sn_ipv6_reassembly_add(&table, source, destination, 99U, 17U,
                                      0U, true, conflict, sizeof(conflict), 201U,
                                      &completed) == SN_IPV6_REASSEMBLY_INVALID);
    }

    sn_ipv6_reassembly_clear(&table);
    assert(sn_ipv6_reassembly_add(&table, source, destination, 77U, 17U,
                                  0U, true, first, sizeof(first), 1000U,
                                  &completed) == SN_IPV6_REASSEMBLY_PENDING);
    assert(sn_ipv6_reassembly_add(&table, source, destination, 77U, 17U,
                                  8U, false, final, sizeof(final),
                                  1000U + SN_IPV6_REASSEMBLY_TIMEOUT_NS,
                                  &completed) == SN_IPV6_REASSEMBLY_PENDING);

    assert(sn_ipv6_reassembly_add(&table, source, destination, 88U, 17U,
                                  0U, false, first, 0U,
                                  3000U, &completed) == SN_IPV6_REASSEMBLY_INVALID);

    sn_ipv6_reassembly_clear(&table);
    return 0;
}
