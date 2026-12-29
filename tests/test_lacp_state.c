#include "sniffit_ng/lacp_state.h"

#include <assert.h>
#include <string.h>

int main(void)
{
    struct sn_lacp_state state;
    uint8_t lacp[60] = {0};

    sn_lacp_state_init(&state);
    lacp[0] = 1U; lacp[1] = 1U;
    lacp[2] = 1U; lacp[3] = 20U;
    lacp[4] = 0U; lacp[5] = 1U;
    lacp[6] = 0x02U; lacp[7] = 0U; lacp[8] = 0U; lacp[9] = 0U;
    lacp[14] = 0U; lacp[15] = 100U;
    lacp[19] = 0x3dU;
    lacp[22] = 2U; lacp[23] = 20U;
    lacp[24] = 0U; lacp[25] = 1U;
    lacp[26] = 0x02U; lacp[27] = 0U; lacp[28] = 0U; lacp[29] = 0U;
    lacp[34] = 0U; lacp[35] = 200U;
    lacp[39] = 0x45U;
    lacp[42] = 3U; lacp[43] = 16U;
    lacp[58] = 0U; lacp[59] = 0U;

    assert(sn_lacp_state_observe(&state, lacp, sizeof(lacp), 1000U));
    assert(state.count == 1U);
    assert(state.observations[0].actor_key == 100U);
    assert(state.observations[0].partner_key == 200U);
    assert(state.observations[0].actor_state == 0x3dU);
    assert(state.observations[0].partner_state == 0x45U);

    lacp[19] = 0x3fU;
    assert(sn_lacp_state_observe(&state, lacp, sizeof(lacp), 2000U));
    assert(state.count == 1U);
    assert(state.observations[0].actor_state == 0x3fU);

    sn_lacp_state_expire(&state, 30000002001ULL);
    assert(state.count == 0U);
    sn_lacp_state_clear(&state);
    assert(state.count == 0U);
    return 0;
}
