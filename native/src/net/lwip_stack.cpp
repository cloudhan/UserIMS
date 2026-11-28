// SPDX-License-Identifier: Apache-2.0
#include "uims/netstack.h"

extern "C" {
#include "lwip/init.h"
#include "lwip/ip_addr.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#include "lwip/udp.h"
}

#include <algorithm>
#include <cstring>
#include <map>
#include <mutex>
#include <vector>

namespace uims {

namespace {

std::once_flag g_lwip_init_once;

void EnsureLwipInit() {
    std::call_once(g_lwip_init_once, []() {
        lwip_init();
    });
}

err_t NetifInitCb(struct netif* netif) {
    netif->name[0] = 'v';
    netif->name[1] = 'c';
    netif->flags = NETIF_FLAG_UP | NETIF_FLAG_LINK_UP;
    return ERR_OK;
}

}  // namespace

struct LwipNetstack::Impl {
    struct UdpSlot {
        int id = 0;
        struct udp_pcb* pcb = nullptr;
        UdpRxCallback rx_cb;
    };

    struct TcpSlot {
        Impl* owner = nullptr;
        int id = 0;
        bool is_listener = false;
        bool connected_notified = false;
        struct tcp_pcb* pcb = nullptr;
        TcpConnectedCallback on_connected;
        TcpAcceptCallback on_accept;
        TcpRxCallback on_rx;
        TcpClosedCallback on_closed;
    };

    struct netif nif{};
    bool configured = false;
    bool has_ipv4 = false;
    bool has_ipv6 = false;
    TxCallback tx_cb;
    int next_sock_id = 1;
    std::map<int, std::unique_ptr<UdpSlot>> udp_sockets;
    std::map<int, std::unique_ptr<TcpSlot>> tcp_sockets;

    static err_t OnOutput(struct netif* netif, struct pbuf* p, const ip4_addr_t* /*ipaddr*/) {
        return EmitPbuf(netif, p);
    }

    static err_t OnOutput6(struct netif* netif, struct pbuf* p, const ip6_addr_t* /*ipaddr*/) {
        return EmitPbuf(netif, p);
    }

    static err_t EmitPbuf(struct netif* netif, struct pbuf* p) {
        auto* self = static_cast<Impl*>(netif->state);
        if (!self || !self->tx_cb || !p || p->tot_len == 0) {
            return ERR_OK;
        }
        std::vector<uint8_t> flat(p->tot_len);
        pbuf_copy_partial(p, flat.data(), p->tot_len, 0);
        self->tx_cb(flat);
        return ERR_OK;
    }

    static void OnUdpRecv(void* arg,
                          struct udp_pcb* /*pcb*/,
                          struct pbuf* p,
                          const ip_addr_t* addr,
                          u16_t port) {
        auto* slot = static_cast<UdpSlot*>(arg);
        if (!p) {
            return;
        }
        if (slot && slot->rx_cb && addr) {
            char ip_buf[64]{};
            ipaddr_ntoa_r(addr, ip_buf, sizeof(ip_buf));
            std::vector<uint8_t> payload(p->tot_len);
            if (p->tot_len > 0) {
                pbuf_copy_partial(p, payload.data(), p->tot_len, 0);
            }
            slot->rx_cb(ip_buf, port, payload);
        }
        pbuf_free(p);
    }

    static err_t OnTcpConnected(void* arg, struct tcp_pcb* /*pcb*/, err_t err) {
        auto* slot = static_cast<TcpSlot*>(arg);
        if (!slot) return ERR_OK;
        slot->connected_notified = true;
        auto cb = slot->on_connected;
        const int id = slot->id;
        if (cb) {
            cb(id, err == ERR_OK);
        }
        return ERR_OK;
    }

    static err_t OnTcpRecv(void* arg, struct tcp_pcb* pcb, struct pbuf* p, err_t err) {
        auto* slot = static_cast<TcpSlot*>(arg);
        if (!slot) {
            if (p) pbuf_free(p);
            return ERR_OK;
        }
        if (p == nullptr || err != ERR_OK) {
            if (p) pbuf_free(p);
            if (pcb) {
                tcp_arg(pcb, nullptr);
                tcp_recv(pcb, nullptr);
                tcp_err(pcb, nullptr);
                tcp_close(pcb);
                slot->pcb = nullptr;
            }
            const int id = slot->id;
            auto closed_cb = std::move(slot->on_closed);
            if (closed_cb) {
                closed_cb(id);
            }
            return ERR_OK;
        }

        std::vector<uint8_t> payload(p->tot_len);
        if (p->tot_len > 0) {
            pbuf_copy_partial(p, payload.data(), p->tot_len, 0);
        }
        if (pcb) {
            tcp_recved(pcb, p->tot_len);
        }
        pbuf_free(p);

        const int id = slot->id;
        auto rx_cb = slot->on_rx;
        if (rx_cb) {
            rx_cb(id, payload);
        }
        return ERR_OK;
    }

    static void OnTcpErr(void* arg, err_t /*err*/) {
        auto* slot = static_cast<TcpSlot*>(arg);
        if (!slot) return;
        // lwIP has already freed slot->pcb before invoking err callback.
        slot->pcb = nullptr;
        const int id = slot->id;
        if (!slot->connected_notified && slot->on_connected) {
            slot->connected_notified = true;
            auto conn_cb = std::move(slot->on_connected);
            conn_cb(id, false);
            return;
        }
        auto closed_cb = std::move(slot->on_closed);
        if (closed_cb) {
            closed_cb(id);
        }
    }

    static err_t OnTcpAccept(void* arg, struct tcp_pcb* newpcb, err_t err) {
        auto* listener = static_cast<TcpSlot*>(arg);
        if (err != ERR_OK || !newpcb || !listener || !listener->owner) {
            if (newpcb) tcp_abort(newpcb);
            return (err != ERR_OK) ? err : static_cast<err_t>(ERR_VAL);
        }
        Impl* self = listener->owner;
        tcp_bind_netif(newpcb, &self->nif);
        tcp_nagle_disable(newpcb);

        auto child = std::make_unique<TcpSlot>();
        child->owner = self;
        child->id = self->next_sock_id++;
        child->connected_notified = true;
        child->pcb = newpcb;
        child->on_rx = listener->on_rx;
        child->on_closed = listener->on_closed;

        tcp_arg(newpcb, child.get());
        tcp_recv(newpcb, &Impl::OnTcpRecv);
        tcp_err(newpcb, &Impl::OnTcpErr);

        char ip_buf[64]{};
        ipaddr_ntoa_r(&newpcb->remote_ip, ip_buf, sizeof(ip_buf));
        const uint16_t peer_port = newpcb->remote_port;
        const int new_id = child->id;
        const int listener_id = listener->id;
        auto accept_cb = listener->on_accept;

        self->tcp_sockets.emplace(new_id, std::move(child));
        if (accept_cb) {
            accept_cb(listener_id, new_id, ip_buf, peer_port);
        }
        return ERR_OK;
    }

    ~Impl() {
        tx_cb = nullptr;
        for (auto& [id, slot] : udp_sockets) {
            if (slot && slot->pcb) {
                udp_recv(slot->pcb, nullptr, nullptr);
                udp_remove(slot->pcb);
                slot->pcb = nullptr;
            }
        }
        udp_sockets.clear();
        for (auto& [id, slot] : tcp_sockets) {
            if (slot && slot->pcb) {
                struct tcp_pcb* p = slot->pcb;
                slot->pcb = nullptr;
                tcp_arg(p, nullptr);
                if (!slot->is_listener) {
                    tcp_recv(p, nullptr);
                    tcp_err(p, nullptr);
                } else {
                    tcp_accept(p, nullptr);
                }
                if (tcp_close(p) != ERR_OK && !slot->is_listener) {
                    tcp_abort(p);
                }
            }
        }
        tcp_sockets.clear();
        tx_cb = nullptr;
        if (configured) {
            netif_remove(&nif);
            configured = false;
        }
    }
};

LwipNetstack::LwipNetstack() : impl_(std::make_unique<Impl>()) {
    EnsureLwipInit();
}

LwipNetstack::~LwipNetstack() = default;

bool LwipNetstack::Configure(std::string_view ipv4_addr,
                             std::string_view ipv4_netmask,
                             std::string_view ipv4_gw,
                             std::string_view ipv6_addr,
                             uint16_t mtu,
                             TxCallback tx_cb) {
    if (impl_->configured) {
        netif_remove(&impl_->nif);
        std::memset(&impl_->nif, 0, sizeof(impl_->nif));
        impl_->configured = false;
    }
    impl_->has_ipv4 = false;
    impl_->has_ipv6 = false;

    impl_->tx_cb = std::move(tx_cb);

    ip4_addr_t ip4{}, mask4{}, gw4{};
    ip4_addr_set_zero(&ip4);
    ip4_addr_set_zero(&mask4);
    ip4_addr_set_zero(&gw4);

    if (!ipv4_addr.empty()) {
        std::string s_ip(ipv4_addr);
        std::string s_mask(ipv4_netmask.empty() ? "255.255.255.0" : ipv4_netmask);
        std::string s_gw(ipv4_gw.empty() ? "0.0.0.0" : ipv4_gw);
        if (!ip4addr_aton(s_ip.c_str(), &ip4) ||
            !ip4addr_aton(s_mask.c_str(), &mask4) ||
            !ip4addr_aton(s_gw.c_str(), &gw4)) {
            return false;
        }
        impl_->has_ipv4 = true;
    }

    if (!netif_add(&impl_->nif, &ip4, &mask4, &gw4, impl_.get(), &NetifInitCb, &ip_input)) {
        return false;
    }

    impl_->nif.mtu = mtu > 0 ? mtu : 1360;
#if LWIP_IPV6
    impl_->nif.mtu6 = impl_->nif.mtu;
    impl_->nif.output_ip6 = &Impl::OnOutput6;
    if (!ipv6_addr.empty()) {
        ip6_addr_t ip6{};
        std::string s_ip6(ipv6_addr);
        if (!ip6addr_aton(s_ip6.c_str(), &ip6)) {
            netif_remove(&impl_->nif);
            return false;
        }
        s8_t idx = -1;
        if (netif_add_ip6_address(&impl_->nif, &ip6, &idx) != ERR_OK || idx < 0) {
            netif_remove(&impl_->nif);
            return false;
        }
        netif_ip6_addr_set_state(&impl_->nif, idx, IP6_ADDR_PREFERRED);
        impl_->has_ipv6 = true;
    }
#else
    (void)ipv6_addr;
#endif

    impl_->nif.output = &Impl::OnOutput;
    netif_set_default(&impl_->nif);
    netif_set_link_up(&impl_->nif);
    netif_set_up(&impl_->nif);
    impl_->configured = true;
    return true;
}

void LwipNetstack::InjectRxPacket(std::span<const uint8_t> ip_packet) {
    if (!impl_->configured || ip_packet.empty()) {
        return;
    }
    struct pbuf* p = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(ip_packet.size()), PBUF_POOL);
    if (!p) {
        return;
    }
    if (pbuf_take(p, ip_packet.data(), static_cast<u16_t>(ip_packet.size())) != ERR_OK) {
        pbuf_free(p);
        return;
    }
    if (impl_->nif.input(p, &impl_->nif) != ERR_OK) {
        pbuf_free(p);
    }
}

void LwipNetstack::PollTimers() {
    sys_check_timeouts();
}

int LwipNetstack::BindUdp(uint16_t local_port, UdpRxCallback rx_cb) {
    u8_t ip_type = IPADDR_TYPE_ANY;
    const ip_addr_t* bind_addr = IP_ANY_TYPE;
    if (impl_->has_ipv4 && !impl_->has_ipv6) {
        ip_type = IPADDR_TYPE_V4;
        bind_addr = netif_ip_addr4(&impl_->nif);
    } else if (!impl_->has_ipv4 && impl_->has_ipv6) {
        ip_type = IPADDR_TYPE_V6;
        bind_addr = &impl_->nif.ip6_addr[0];
    }

    struct udp_pcb* pcb = udp_new_ip_type(ip_type);
    if (!pcb) {
        return -1;
    }
    udp_bind_netif(pcb, &impl_->nif);
    if (udp_bind(pcb, bind_addr, local_port) != ERR_OK) {
        udp_remove(pcb);
        return -1;
    }
    auto slot = std::make_unique<Impl::UdpSlot>();
    slot->id = impl_->next_sock_id++;
    slot->pcb = pcb;
    slot->rx_cb = std::move(rx_cb);
    udp_recv(pcb, &Impl::OnUdpRecv, slot.get());
    const int id = slot->id;
    impl_->udp_sockets.emplace(id, std::move(slot));
    return id;
}

bool LwipNetstack::SendUdp(int socket_id,
                           std::string_view dst_ip,
                           uint16_t dst_port,
                           std::span<const uint8_t> payload) {
    auto it = impl_->udp_sockets.find(socket_id);
    if (it == impl_->udp_sockets.end() || !it->second || !it->second->pcb) {
        return false;
    }
    ip_addr_t addr{};
    std::string dst_str(dst_ip);
    if (!ipaddr_aton(dst_str.c_str(), &addr)) {
        return false;
    }
    struct pbuf* p = pbuf_alloc(PBUF_TRANSPORT, static_cast<u16_t>(payload.size()), PBUF_RAM);
    if (!p) {
        return false;
    }
    if (!payload.empty()) {
        pbuf_take(p, payload.data(), static_cast<u16_t>(payload.size()));
    }
    const err_t err = udp_sendto_if(it->second->pcb, p, &addr, dst_port, &impl_->nif);
    pbuf_free(p);
    return err == ERR_OK;
}

void LwipNetstack::CloseUdp(int socket_id) {
    auto it = impl_->udp_sockets.find(socket_id);
    if (it == impl_->udp_sockets.end()) {
        return;
    }
    if (it->second && it->second->pcb) {
        udp_recv(it->second->pcb, nullptr, nullptr);
        udp_remove(it->second->pcb);
        it->second->pcb = nullptr;
    }
    impl_->udp_sockets.erase(it);
}

uint16_t LwipNetstack::GetUdpLocalPort(int socket_id) const {
    auto it = impl_->udp_sockets.find(socket_id);
    if (it == impl_->udp_sockets.end() || !it->second || !it->second->pcb) {
        return 0;
    }
    return it->second->pcb->local_port;
}

int LwipNetstack::ConnectTcp(uint16_t local_port,
                             std::string_view remote_ip,
                             uint16_t remote_port,
                             TcpConnectedCallback on_connected,
                             TcpRxCallback on_rx,
                             TcpClosedCallback on_closed) {
    if (!impl_->configured || remote_port == 0) {
        return -1;
    }
    ip_addr_t raddr{};
    std::string rstr(remote_ip);
    if (!ipaddr_aton(rstr.c_str(), &raddr)) {
        return -1;
    }

    const u8_t ip_type = IP_IS_V6(&raddr) ? IPADDR_TYPE_V6 : IPADDR_TYPE_V4;
    struct tcp_pcb* pcb = tcp_new_ip_type(ip_type);
    if (!pcb) {
        return -1;
    }
    tcp_bind_netif(pcb, &impl_->nif);
    tcp_nagle_disable(pcb);

    const ip_addr_t* bind_ip = IP_IS_V6(&raddr)
                                   ? (impl_->has_ipv6 ? &impl_->nif.ip6_addr[0] : IP6_ADDR_ANY)
                                   : (impl_->has_ipv4 ? netif_ip_addr4(&impl_->nif) : IP4_ADDR_ANY);
    if (tcp_bind(pcb, bind_ip, local_port) != ERR_OK) {
        tcp_abort(pcb);
        return -1;
    }

    auto slot = std::make_unique<Impl::TcpSlot>();
    slot->owner = impl_.get();
    slot->id = impl_->next_sock_id++;
    slot->pcb = pcb;
    slot->on_connected = std::move(on_connected);
    slot->on_rx = std::move(on_rx);
    slot->on_closed = std::move(on_closed);

    tcp_arg(pcb, slot.get());
    tcp_recv(pcb, &Impl::OnTcpRecv);
    tcp_err(pcb, &Impl::OnTcpErr);

    const err_t cerr = tcp_connect(pcb, &raddr, remote_port, &Impl::OnTcpConnected);
    if (cerr != ERR_OK) {
        tcp_arg(pcb, nullptr);
        tcp_recv(pcb, nullptr);
        tcp_err(pcb, nullptr);
        tcp_abort(pcb);
        return -1;
    }

    const int id = slot->id;
    impl_->tcp_sockets.emplace(id, std::move(slot));
    return id;
}

int LwipNetstack::ListenTcp(uint16_t local_port,
                            TcpAcceptCallback on_accept,
                            TcpRxCallback on_rx,
                            TcpClosedCallback on_closed) {
    if (!impl_->configured) {
        return -1;
    }
    u8_t ip_type = IPADDR_TYPE_ANY;
    const ip_addr_t* bind_addr = IP_ANY_TYPE;
    if (impl_->has_ipv4 && !impl_->has_ipv6) {
        ip_type = IPADDR_TYPE_V4;
        bind_addr = netif_ip_addr4(&impl_->nif);
    } else if (!impl_->has_ipv4 && impl_->has_ipv6) {
        ip_type = IPADDR_TYPE_V6;
        bind_addr = &impl_->nif.ip6_addr[0];
    }

    struct tcp_pcb* pcb = tcp_new_ip_type(ip_type);
    if (!pcb) {
        return -1;
    }
    tcp_bind_netif(pcb, &impl_->nif);
    if (tcp_bind(pcb, bind_addr, local_port) != ERR_OK) {
        tcp_abort(pcb);
        return -1;
    }
    struct tcp_pcb* lpcb = tcp_listen(pcb);
    if (!lpcb) {
        tcp_abort(pcb);
        return -1;
    }
    tcp_bind_netif(lpcb, &impl_->nif);

    auto slot = std::make_unique<Impl::TcpSlot>();
    slot->owner = impl_.get();
    slot->id = impl_->next_sock_id++;
    slot->is_listener = true;
    slot->pcb = lpcb;
    slot->on_accept = std::move(on_accept);
    slot->on_rx = std::move(on_rx);
    slot->on_closed = std::move(on_closed);

    tcp_arg(lpcb, slot.get());
    tcp_accept(lpcb, &Impl::OnTcpAccept);

    const int id = slot->id;
    impl_->tcp_sockets.emplace(id, std::move(slot));
    return id;
}

bool LwipNetstack::SendTcp(int conn_id, std::span<const uint8_t> data) {
    auto it = impl_->tcp_sockets.find(conn_id);
    if (it == impl_->tcp_sockets.end() || !it->second || !it->second->pcb ||
        it->second->is_listener) {
        return false;
    }
    if (data.empty()) {
        return true;
    }
    struct tcp_pcb* pcb = it->second->pcb;
    size_t offset = 0;
    while (offset < data.size()) {
        const size_t avail = tcp_sndbuf(pcb);
        if (avail == 0) {
            (void)tcp_output(pcb);
            return false;
        }
        const u16_t chunk = static_cast<u16_t>(std::min<size_t>(avail, data.size() - offset));
        const err_t werr = tcp_write(pcb, data.data() + offset, chunk, TCP_WRITE_FLAG_COPY);
        if (werr != ERR_OK) {
            return false;
        }
        offset += chunk;
    }
    return tcp_output(pcb) == ERR_OK;
}

void LwipNetstack::CloseTcp(int conn_id) {
    auto it = impl_->tcp_sockets.find(conn_id);
    if (it == impl_->tcp_sockets.end()) {
        return;
    }
    if (it->second && it->second->pcb) {
        struct tcp_pcb* pcb = it->second->pcb;
        it->second->pcb = nullptr;
        tcp_arg(pcb, nullptr);
        if (it->second->is_listener) {
            tcp_accept(pcb, nullptr);
        } else {
            tcp_recv(pcb, nullptr);
            tcp_err(pcb, nullptr);
        }
        (void)tcp_close(pcb);
    }
    impl_->tcp_sockets.erase(it);
}

uint16_t LwipNetstack::GetTcpLocalPort(int id) const {
    auto it = impl_->tcp_sockets.find(id);
    if (it == impl_->tcp_sockets.end() || !it->second || !it->second->pcb) {
        return 0;
    }
    return it->second->pcb->local_port;
}

}  // namespace uims
