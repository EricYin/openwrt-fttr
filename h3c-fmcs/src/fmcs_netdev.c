/*
 * H3C HM2004-DU Micro-OLT Virtual Control Interfaces:
 * - molt_omci: OMCI control channel (intercepted from fttr0 priority-1 VLAN frames)
 * - molt_ploam: PLOAM control channel
 *
 * Downstream ONU data ports (fttr1..fttr16) are standard Linux 802.1Q VLAN
 * subinterfaces over fttr0, managed by userspace and accelerated natively by
 * Airoha PPE via netfilter flowtables.
 */

#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/skbuff.h>
#include <linux/if_vlan.h>
#include <linux/if_arp.h>
#include <linux/rtnetlink.h>
#include <linux/limits.h>
#include <linux/netfilter.h>
#include <linux/netfilter_netdev.h>
#include "fmcs.h"

#if !IS_ENABLED(CONFIG_NETFILTER_INGRESS)
#error "h3c-fmcs requires CONFIG_NETFILTER_INGRESS to intercept OMCI before vlan_do_receive()"
#endif

static unsigned int fmcs_omci_ingress_hook(void *priv_ptr,
					   struct sk_buff *skb,
					   const struct nf_hook_state *state);

/* Binding is by name only at discovery. Once bound, identity survives rename. */
static struct net_device *fmcs_lower_get(struct fmcs_priv *priv)
{
	struct net_device *lower;

	rcu_read_lock();
	lower = rcu_dereference(priv->fttr_lower);
	if (lower)
		dev_hold(lower);
	rcu_read_unlock();
	return lower;
}

static void fmcs_lower_unlink(struct fmcs_priv *priv)
{
	struct net_device *lower = rtnl_dereference(priv->fttr_lower);

	ASSERT_RTNL();
	if (!lower)
		return;
	rcu_assign_pointer(priv->fttr_lower, NULL);
	nf_unregister_net_hook(&init_net, &priv->fttr_nf_hook);
	priv->fttr_nf_hook.dev = NULL;
	dev_put(lower);
}

static int fmcs_lower_link(struct fmcs_priv *priv, struct net_device *lower)
{
	int ret;

	ASSERT_RTNL();
	if (lower->type != ARPHRD_ETHER || lower->mtu < ETH_MIN_MTU)
		return -EINVAL;
	/*
	 * Register at NF_NETDEV_INGRESS (priority INT_MIN) so PCP=1 OMCI
	 * frames are intercepted strictly before vlan_do_receive() dispatches
	 * or drops matching 802.1Q VID 0x100..0x10f frames on fttr1..fttr16.
	 */
	memset(&priv->fttr_nf_hook, 0, sizeof(priv->fttr_nf_hook));
	priv->fttr_nf_hook.hook = fmcs_omci_ingress_hook;
	priv->fttr_nf_hook.priv = priv;
	priv->fttr_nf_hook.pf = NFPROTO_NETDEV;
	priv->fttr_nf_hook.hooknum = NF_NETDEV_INGRESS;
	priv->fttr_nf_hook.priority = INT_MIN;
	priv->fttr_nf_hook.dev = lower;
	ret = nf_register_net_hook(&init_net, &priv->fttr_nf_hook);
	if (ret) {
		priv->fttr_nf_hook.dev = NULL;
		return ret;
	}
	dev_hold(lower);
	rcu_assign_pointer(priv->fttr_lower, lower);
	return 0;
}

static int fmcs_netdev_event(struct notifier_block *nb,
			     unsigned long event, void *ptr)
{
	struct fmcs_priv *priv = container_of(nb, struct fmcs_priv, fttr_netdev_nb);
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct net_device *lower = rtnl_dereference(priv->fttr_lower);
	int ret;

	if (dev == lower) {
		if (event == NETDEV_UNREGISTER)
			fmcs_lower_unlink(priv);
		return NOTIFY_OK;
	}
	if (!lower && (event == NETDEV_REGISTER || event == NETDEV_CHANGENAME) &&
	    net_eq(dev_net(dev), &init_net) && !strcmp(dev->name, "fttr0")) {
		ret = fmcs_lower_link(priv, dev);
		if (ret)
			dev_warn(priv->dev, "cannot bind fttr0 lower device: %d\n", ret);
	}
	return NOTIFY_DONE;
}

static netdev_tx_t fmcs_omci_xmit(struct sk_buff *skb, struct net_device *dev)
{
	struct fmcs_priv *priv = *(struct fmcs_priv **)netdev_priv(dev);
	struct net_device *dst_dev;
	u32 msg_type, onu_id;
	u16 vlan_tci;

	dev->stats.tx_packets++;
	dev->stats.tx_bytes += skb->len;

	/*
	 * The OMCI transport uses an 8-byte header:
	 * [0..3]: htonl(3) (OMCI frame type)
	 * [4..7]: htonl(onu_id)
	 * [8..55]: 48-byte OMCI payload
	 */
	if (skb->len < 8) {
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}

	msg_type = be32_to_cpup((__be32 *)skb->data);
	onu_id = be32_to_cpup((__be32 *)(skb->data + 4));

	if (msg_type == 3 && onu_id <= 15 && skb->len == 56 &&
	    !skb_linearize(skb)) {
		/* The bound lower is the FPGA SerDes link, including after rename. */
		dst_dev = fmcs_lower_get(priv);

		if (dst_dev) {
			/* Allocate fresh skb with headroom for 16-byte header */
			u32 omci_len = skb->len - 8;
			struct sk_buff *nskb = alloc_skb(16 + omci_len + 32, GFP_ATOMIC);
			if (nskb) {
				u8 *p;
				skb_reserve(nskb, 2); /* align IP/payload */
				p = skb_put(nskb, 16 + omci_len);

				/* Dest MAC: AA:AA:AA:AA:AA:AA */
				memset(p, 0xaa, 6);
				/* Src MAC: 55:55:55:55:55:55 */
				memset(p + 6, 0x55, 6);
				/* EtherType: 0x8100 (802.1Q) */
				p[12] = 0x81;
				p[13] = 0x00;
				/* VLAN TCI: Priority=1 (0x2000) | ONU_ID */
				vlan_tci = READ_ONCE(priv->omci_channel[onu_id]);
				vlan_tci = 0x2000 | (vlan_tci ? vlan_tci : onu_id);
				p[14] = (u8)(vlan_tci >> 8);
				p[15] = (u8)(vlan_tci & 0xff);

				/* Copy 48-byte OMCI payload */
				memcpy(p + 16, skb->data + 8, omci_len);

				/* HSGMII TX pads the proprietary envelope to 68 bytes.
				 * A 64-byte baseline envelope was observed to receive no reply.
				 * Padding follows the OMCI CRC and is not part of the PDU.
				 */
				if (nskb->len < 68)
					skb_put_zero(nskb, 68 - nskb->len);

				nskb->dev = dst_dev;
				skb_reset_mac_header(nskb);
				skb_reset_network_header(nskb);
				nskb->protocol = htons(0x88b5);
				pr_debug("fmcs: OMCI TX fttr0 onu_id %u len %u\n", onu_id, nskb->len);
				dev_queue_xmit(nskb);
			}
			dev_put(dst_dev);
		}
	}

	dev_kfree_skb_any(skb);
	return NETDEV_TX_OK;
}

static void fmcs_ploam_tx_work(struct work_struct *work)
{
	struct fmcs_priv *priv = container_of(work, struct fmcs_priv, ploam_tx_work);
	struct sk_buff *skb;

	while ((skb = skb_dequeue(&priv->ploam_tx_queue))) {
		if (fmcs_spi_send_ploam(priv, skb->data, skb->len))
			priv->ploam_dev->stats.tx_errors++;
		dev_kfree_skb(skb);
	}
}

static netdev_tx_t fmcs_ploam_xmit(struct sk_buff *skb, struct net_device *dev)
{
	struct fmcs_priv *priv = *(struct fmcs_priv **)netdev_priv(dev);

	dev->stats.tx_packets++;
	dev->stats.tx_bytes += skb->len;

	/* ndo_start_xmit runs in atomic context; SPI controller locks sleep. */
	if (priv && atomic_read(&priv->fpga_status) == FMCS_FPGA_STATUS_READY &&
	    skb->len == 13 && skb_queue_len(&priv->ploam_tx_queue) < 64 &&
	    !skb_linearize(skb)) {
		skb_queue_tail(&priv->ploam_tx_queue, skb);
		schedule_work(&priv->ploam_tx_work);
		return NETDEV_TX_OK;
	}

	dev->stats.tx_dropped++;
	dev_kfree_skb_any(skb);
	return NETDEV_TX_OK;
}

static const struct net_device_ops fmcs_omci_ops = {
	.ndo_start_xmit = fmcs_omci_xmit,
};

static const struct net_device_ops fmcs_ploam_ops = {
	.ndo_start_xmit = fmcs_ploam_xmit,
};

void fmcs_rx_omci_frame(struct fmcs_priv *priv, const u8 *data, size_t len)
{
	struct sk_buff *skb;

	if (!priv->omci_dev || !(priv->omci_dev->flags & IFF_UP))
		return;

	skb = netdev_alloc_skb(priv->omci_dev, len + 2);
	if (!skb)
		return;

	skb_reserve(skb, 2);
	skb_put_data(skb, data, len);
	skb->dev = priv->omci_dev;
	skb_reset_mac_header(skb);
	skb->protocol = htons(ETH_P_802_2);

	priv->omci_dev->stats.rx_packets++;
	priv->omci_dev->stats.rx_bytes += len;
	netif_rx(skb);
}

void fmcs_rx_ploam_frame(struct fmcs_priv *priv, const u8 *data, size_t len)
{
	struct sk_buff *skb;

	if (!priv->ploam_dev || !(priv->ploam_dev->flags & IFF_UP))
		return;

	skb = netdev_alloc_skb(priv->ploam_dev, len + 2);
	if (!skb)
		return;

	skb_reserve(skb, 2);
	skb_put_data(skb, data, len);
	skb->dev = priv->ploam_dev;
	skb_reset_mac_header(skb);
	skb->protocol = htons(ETH_P_802_2);

	priv->ploam_dev->stats.rx_packets++;
	priv->ploam_dev->stats.rx_bytes += len;
	netif_rx(skb);
}

static unsigned int fmcs_omci_ingress_hook(void *priv_ptr,
					   struct sk_buff *skb,
					   const struct nf_hook_state *state)
{
	struct fmcs_priv *priv = priv_ptr;
	u16 vlan_tci, vlan_id, onu_id;
	u8 omci_buf[56];
	int mac_len;

	/* Fast path: pass all non-OMCI traffic directly to flowtable / standard
	 * Linux 802.1Q VLAN subinterfaces (fttr1..fttr16) with zero copy.
	 */
	if (unlikely(!skb_vlan_tag_present(skb) ||
		     skb->vlan_proto != htons(ETH_P_8021Q)))
		return NF_ACCEPT;

	vlan_tci = skb_vlan_tag_get(skb);
	if (likely(((vlan_tci >> 13) & 0x07) != 1))
		return NF_ACCEPT;

	vlan_id = vlan_tci & 0x0fff;
	onu_id = vlan_id;
	if (vlan_id >= 0x100 && vlan_id <= 0x10f &&
	    READ_ONCE(priv->omci_channel[vlan_id - 0x100]) == vlan_id)
		onu_id = vlan_id - 0x100;
	if (onu_id > 15)
		return NF_ACCEPT;

	/* Priority 1 (0x2000): OMCI response frame from sub-gateway.
	 * No inner EtherType: the first two OMCI bytes occupy h_proto
	 * after VLAN untagging, i.e. two bytes before skb->data.
	 */
	if (!skb_mac_header_was_set(skb) ||
	    skb_mac_header(skb) < skb->head ||
	    skb_mac_header(skb) > skb->data)
		goto stolen;
	mac_len = skb->data - skb_mac_header(skb);
	if (mac_len != ETH_HLEN || skb->len < 46)
		goto stolen;

	/*
	 * Deliver 56-byte frame to molt_omci:
	 * [0..3]: htonl(3)
	 * [4..7]: htonl(mapped ONU-ID)
	 * [8..55]: 48-byte OMCI payload
	 */
	*(__be32 *)&omci_buf[0] = cpu_to_be32(3);
	*(__be32 *)&omci_buf[4] = cpu_to_be32(onu_id);
	if (skb_copy_bits(skb, 12 - mac_len, &omci_buf[8], 48))
		goto stolen;

	pr_debug("fmcs: OMCI RX fttr0 onu_id %u len %zu\n", onu_id, sizeof(omci_buf));
	fmcs_rx_omci_frame(priv, omci_buf, sizeof(omci_buf));

stolen:
	dev_kfree_skb_any(skb);
	return NF_STOLEN;
}

int fmcs_netdevs_init(struct fmcs_priv *priv)
{
	int ret;

	skb_queue_head_init(&priv->ploam_tx_queue);
	INIT_WORK(&priv->ploam_tx_work, fmcs_ploam_tx_work);

	/* Create molt_omci */
	priv->omci_dev = alloc_netdev(sizeof(struct fmcs_priv *), "molt_omci",
				      NET_NAME_UNKNOWN, ether_setup);
	if (!priv->omci_dev)
		return -ENOMEM;

	priv->omci_dev->netdev_ops = &fmcs_omci_ops;
	priv->omci_dev->type = ARPHRD_NONE;
	priv->omci_dev->hard_header_len = 0;
	priv->omci_dev->header_ops = NULL;
	priv->omci_dev->flags = IFF_NOARP;
	*(struct fmcs_priv **)netdev_priv(priv->omci_dev) = priv;
	eth_hw_addr_random(priv->omci_dev);

	ret = register_netdev(priv->omci_dev);
	if (ret) {
		free_netdev(priv->omci_dev);
		priv->omci_dev = NULL;
		return ret;
	}

	/* Create molt_ploam */
	priv->ploam_dev = alloc_netdev(sizeof(struct fmcs_priv *), "molt_ploam",
				       NET_NAME_UNKNOWN, ether_setup);
	if (!priv->ploam_dev) {
		unregister_netdev(priv->omci_dev);
		free_netdev(priv->omci_dev);
		priv->omci_dev = NULL;
		return -ENOMEM;
	}

	priv->ploam_dev->netdev_ops = &fmcs_ploam_ops;
	priv->ploam_dev->type = ARPHRD_NONE;
	priv->ploam_dev->hard_header_len = 0;
	priv->ploam_dev->header_ops = NULL;
	priv->ploam_dev->flags = IFF_NOARP;
	*(struct fmcs_priv **)netdev_priv(priv->ploam_dev) = priv;
	eth_hw_addr_random(priv->ploam_dev);

	ret = register_netdev(priv->ploam_dev);
	if (ret) {
		free_netdev(priv->ploam_dev);
		priv->ploam_dev = NULL;
		unregister_netdev(priv->omci_dev);
		free_netdev(priv->omci_dev);
		priv->omci_dev = NULL;
		return ret;
	}

	priv->fttr_netdev_nb.notifier_call = fmcs_netdev_event;
	ret = register_netdevice_notifier(&priv->fttr_netdev_nb);
	if (ret) {
		unregister_netdev(priv->ploam_dev);
		free_netdev(priv->ploam_dev);
		priv->ploam_dev = NULL;
		unregister_netdev(priv->omci_dev);
		free_netdev(priv->omci_dev);
		priv->omci_dev = NULL;
		return ret;
	}

	return 0;
}

void fmcs_netdevs_exit(struct fmcs_priv *priv)
{
	unregister_netdevice_notifier(&priv->fttr_netdev_nb);
	rtnl_lock();
	fmcs_lower_unlink(priv);
	rtnl_unlock();

	if (priv->ploam_dev) {
		unregister_netdev(priv->ploam_dev);
		cancel_work_sync(&priv->ploam_tx_work);
		skb_queue_purge(&priv->ploam_tx_queue);
		free_netdev(priv->ploam_dev);
		priv->ploam_dev = NULL;
	}
	if (priv->omci_dev) {
		unregister_netdev(priv->omci_dev);
		free_netdev(priv->omci_dev);
		priv->omci_dev = NULL;
	}
}
