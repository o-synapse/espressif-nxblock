#pragma once
struct pbuf;
struct netif;
int nxb_ip4_input_hook(struct pbuf *p, struct netif *inp);
#define LWIP_HOOK_IP4_INPUT(p, inp) nxb_ip4_input_hook((p), (inp))
