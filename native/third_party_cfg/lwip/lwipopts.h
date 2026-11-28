// SPDX-License-Identifier: Apache-2.0
#ifndef UIMS_LWIPOPTS_H
#define UIMS_LWIPOPTS_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif
uint32_t uims_lwip_rand(void);
#ifdef __cplusplus
}
#endif

#define NO_SYS                      1
#define SYS_LIGHTWEIGHT_PROT        0

#define MEM_LIBC_MALLOC             1
#define MEMP_MEM_MALLOC             1
#define MEM_ALIGNMENT               8

#define LWIP_IPV4                   1
#define LWIP_IPV6                   1
#define LWIP_IPV6_FORWARD           0
#define LWIP_IPV6_FRAG              1
#define LWIP_IPV6_REASS             1
#define IPV6_FRAG_COPYHEADER        1
#define LWIP_IPV6_AUTOCONFIG        0
#define LWIP_IPV6_DUP_DETECT_ATTEMPTS 0
#define LWIP_IPV6_SEND_ROUTER_SOLICIT 0

#define LWIP_ARP                    0
#define LWIP_ETHERNET               0
#define LWIP_NETIF_LOOPBACK         1
#define LWIP_LOOPBACK_MAX_PBUFS     8

#define LWIP_RAW                    1
#define LWIP_ICMP                   1
#define LWIP_ICMP6                  1
#define LWIP_IGMP                   0
#define LWIP_IPV6_MLD               0
#define LWIP_DHCP                   0
#define LWIP_AUTOIP                 0
#define LWIP_DNS                    0
#define LWIP_UDP                    1
#define LWIP_TCP                    1
#define LWIP_TCP_KEEPALIVE          1

#define LWIP_SOCKET                 0
#define LWIP_NETCONN                0
#define LWIP_NETIF_API              0
#define LWIP_STATS                  0
#define LWIP_PROVIDE_ERRNO          0
#define LWIP_CHECKSUM_ON_COPY       1
#define LWIP_CHECKSUM_CTRL_PER_NETIF 0

#define TCP_MSS                     1220
#define TCP_WND                     (16 * TCP_MSS)
#define TCP_SND_BUF                 (16 * TCP_MSS)
#define TCP_SND_QUEUELEN            32
#define PBUF_POOL_SIZE              64
#define PBUF_POOL_BUFSIZE           1600

#define LWIP_RAND()                 uims_lwip_rand()

/* Namespace lwIP functions that collide with baresip/re */
#define tcp_accept                  uims_lwip_tcp_accept
#define tcp_connect                 uims_lwip_tcp_connect
#define udp_connect                 uims_lwip_udp_connect
#define udp_send                    uims_lwip_udp_send

#endif /* UIMS_LWIPOPTS_H */
