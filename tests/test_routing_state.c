#include "sniffit_ng/routing_state.h"

#include <assert.h>
#include <string.h>

int main(void)
{
    struct sn_rip_state rip;
    struct sn_isis_state isis;
    struct sn_hsrp_state hsrp;
    struct sn_glbp_state glbp;
    uint8_t rip_message[24] = {0};
    uint8_t isis_pdu[27] = {0x83U,27U,1U,0U,16U,1U};
    uint8_t hsrp_message[20] = {0};
    uint8_t glbp_message[24] = {0};

    sn_rip_state_init(&rip);
    rip_message[0]=2U; rip_message[1]=2U;
    rip_message[4]=0U; rip_message[5]=2U;
    rip_message[8]=192U; rip_message[9]=0U; rip_message[10]=2U; rip_message[11]=0U;
    rip_message[20]=192U; rip_message[21]=0U; rip_message[22]=2U; rip_message[23]=1U;
    assert(sn_rip_state_observe(&rip, rip_message, sizeof(rip_message), 100U));
    assert(rip.count == 1U);

    sn_isis_state_init(&isis);
    isis_pdu[10]=0x49U; isis_pdu[11]=0; isis_pdu[12]=0; isis_pdu[13]=0; isis_pdu[14]=0; isis_pdu[15]=1U;
    assert(sn_isis_state_observe(&isis, isis_pdu, sizeof(isis_pdu), 100U));
    assert(isis.count == 1U);

    sn_hsrp_state_init(&hsrp);
    hsrp_message[0]=0U; hsrp_message[1]=0U; hsrp_message[2]=4U; hsrp_message[5]=100U; hsrp_message[6]=7U;
    hsrp_message[16]=192U; hsrp_message[17]=0U; hsrp_message[18]=2U; hsrp_message[19]=1U;
    assert(sn_hsrp_state_observe(&hsrp, hsrp_message, sizeof(hsrp_message), 100U));
    assert(hsrp.count == 1U && hsrp.groups[0].state == 4U);

    sn_glbp_state_init(&glbp);
    glbp_message[0]=1U; glbp_message[1]=1U; glbp_message[2]=10U; glbp_message[4]=100U; glbp_message[5]=3U;
    glbp_message[20]=192U; glbp_message[21]=0U; glbp_message[22]=2U; glbp_message[23]=254U;
    assert(sn_glbp_state_observe(&glbp, glbp_message, sizeof(glbp_message), 100U));
    assert(glbp.count == 1U && glbp.groups[0].priority == 100U);

    sn_rip_state_expire(&rip, 30000000101ULL);
    sn_isis_state_expire(&isis, 30000000101ULL);
    sn_hsrp_state_expire(&hsrp, 30000000101ULL);
    sn_glbp_state_expire(&glbp, 30000000101ULL);
    assert(rip.count == 0U && isis.count == 0U && hsrp.count == 0U && glbp.count == 0U);
    return 0;
}
