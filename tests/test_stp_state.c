#include "sniffit_ng/stp_state.h"

#include <assert.h>
#include <string.h>

int main(void)
{
    struct sn_stp_state state;
    uint8_t source_a[6] = {0x02, 0, 0, 0, 0, 1};
    uint8_t source_b[6] = {0x02, 0, 0, 0, 0, 2};
    uint8_t bpdu_a[36] = {0};
    uint8_t bpdu_b[36] = {0};

    sn_stp_state_init(&state);

    bpdu_a[0] = 0; bpdu_a[2] = 0; bpdu_a[3] = 0;
    bpdu_a[5] = 0x80; bpdu_a[7] = 0x00; bpdu_a[8] = 0x11;
    bpdu_a[9] = 0x22; bpdu_a[10] = 0x33; bpdu_a[11] = 0x44; bpdu_a[12] = 0x55;
    bpdu_a[13] = 0; bpdu_a[14] = 0; bpdu_a[15] = 0; bpdu_a[16] = 100;
    bpdu_a[17] = 0x80; bpdu_a[23] = 1;
    bpdu_a[25] = 0x80; bpdu_a[26] = 1;

    bpdu_b[0] = 0; bpdu_b[2] = 0; bpdu_b[3] = 0;
    bpdu_b[5] = 0x80; bpdu_b[7] = 0x00; bpdu_b[8] = 0x11;
    bpdu_b[9] = 0x22; bpdu_b[10] = 0x33; bpdu_b[11] = 0x44; bpdu_b[12] = 0x66;
    bpdu_b[13] = 0; bpdu_b[14] = 0; bpdu_b[15] = 0; bpdu_b[16] = 100;
    bpdu_b[17] = 0x80; bpdu_b[23] = 2;
    bpdu_b[25] = 0x80; bpdu_b[26] = 2;

    assert(sn_stp_state_observe(&state, source_a, bpdu_a, sizeof(bpdu_a), 100U));
    assert(state.count == 1U && state.elected);
    assert(memcmp(state.elected_root_id, bpdu_a + 5U, SN_STP_BRIDGE_ID_SIZE) == 0);

    assert(sn_stp_state_observe(&state, source_b, bpdu_b, sizeof(bpdu_b), 30000000000ULL));
    assert(state.count == 2U);
    assert(memcmp(state.elected_root_id, bpdu_a + 5U, SN_STP_BRIDGE_ID_SIZE) == 0);

    sn_stp_state_expire(&state, 30000000101ULL);
    assert(state.count == 1U);
    assert(memcmp(state.elected_root_id, bpdu_b + 5U, SN_STP_BRIDGE_ID_SIZE) == 0);

    sn_stp_state_clear(&state);
    assert(state.count == 0U && !state.elected);
    return 0;
}
