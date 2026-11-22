#ifndef SNIFFIT_NG_ARP_VENDOR_H
#define SNIFFIT_NG_ARP_VENDOR_H

#include <stdint.h>
#include <stdio.h>

struct sn_arp_vendor_db;

struct sn_arp_vendor_db *sn_arp_vendor_load(FILE *stream);
const char *sn_arp_vendor_lookup(const struct sn_arp_vendor_db *database, const uint8_t mac[6]);
void sn_arp_vendor_free(struct sn_arp_vendor_db *database);

#endif