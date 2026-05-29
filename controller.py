"""
Ryu SDN controller with blockchain-backed access control and DDoS mitigation.

Run with:
    ryu-manager controller.py
"""
import os
import time
import logging
from collections import defaultdict, deque

import yaml
import requests

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import ethernet, ether_types, ipv4, packet


class BlockchainSDNController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        with open('config.yml', 'r') as f:
            self.cfg = yaml.safe_load(f)

        log_cfg = self.cfg.get('logging', {})
        logging.basicConfig(
            level=getattr(logging, log_cfg.get('level', 'INFO')),
            format=log_cfg.get('format', '%(asctime)s %(levelname)s %(message)s'),
            handlers=[
                logging.StreamHandler(),
                logging.FileHandler(log_cfg.get('file', 'controller.log')),
            ],
        )
        self.logger = logging.getLogger(__name__)

        ddos = self.cfg['security']['ddos']
        self.ddos_enabled = ddos['enabled']
        self.pkt_threshold = ddos['packet_in_threshold']
        self.window_sec = ddos['window_seconds']
        self.block_sec = ddos['block_seconds']
        self.report_to_service = ddos.get('report_to_service', False)
        self.report_cooldown = ddos.get('report_cooldown_seconds', 30)

        srv = self.cfg.get('blockchain_server', {})
        host = srv.get('host', '127.0.0.1')
        if host == '0.0.0.0':
            host = '127.0.0.1'
        self.service_url = f"http://{host}:{srv.get('port', 5000)}"
        self.api_key = os.getenv('API_KEY', self.cfg.get('api_key', ''))

        self.net_addrs = self.cfg['network']

        # {dpid: {mac: port}}
        self.mac_to_port = defaultdict(dict)
        # {(dpid, mac): deque of timestamps}
        self.pkt_times = defaultdict(deque)
        # {(dpid, mac): unblock_timestamp}
        self.blocked = {}
        # {(dpid, mac): last_report_timestamp}
        self.last_report = {}

        self.logger.info("BlockchainSDNController started")

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _headers(self):
        h = {'Content-Type': 'application/json'}
        if self.api_key:
            h['X-API-Key'] = self.api_key
        return h

    def _add_flow(self, dp, priority, match, actions,
                  idle_timeout=0, hard_timeout=0):
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=dp,
            priority=priority,
            match=match,
            instructions=inst,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
        )
        dp.send_msg(mod)

    def _install_drop(self, dp, src_mac):
        parser = dp.ofproto_parser
        match = parser.OFPMatch(eth_src=src_mac)
        self._add_flow(dp, priority=10, match=match, actions=[],
                       hard_timeout=self.block_sec)
        self.logger.warning(
            "DROP flow installed for %s on datapath %s (%ds)",
            src_mac, dp.id, self.block_sec,
        )

    def _is_ddos(self, dpid, src_mac):
        key = (dpid, src_mac)
        now = time.time()
        ts = self.pkt_times[key]
        while ts and ts[0] < now - self.window_sec:
            ts.popleft()
        ts.append(now)
        return len(ts) > self.pkt_threshold

    def _report_attack(self, dp, src_mac, src_ip, in_port):
        if not self.report_to_service:
            return
        key = (dp.id, src_mac)
        now = time.time()
        if now - self.last_report.get(key, 0) < self.report_cooldown:
            return
        self.last_report[key] = now

        # Map datapath id to a network switch address for on-chain recording
        switch_key = 'switch1' if dp.id == 1 else 'switch2'
        device_address = self.net_addrs.get(switch_key)

        payload = {
            'source_mac': src_mac,
            'source_ip': src_ip,
            'datapath_id': dp.id,
            'in_port': in_port,
            'reason': 'rate_limit_exceeded',
            'packet_count': len(self.pkt_times[(dp.id, src_mac)]),
            'window_seconds': self.window_sec,
            'block_seconds': self.block_sec,
            'block_until': int(now + self.block_sec),
            'device_address': device_address,
            'nonce': int(now * 1000),
        }
        try:
            resp = requests.post(
                f"{self.service_url}/security/report_attack",
                json=payload,
                headers=self._headers(),
                timeout=3,
            )
            if resp.ok:
                self.logger.info("Attack reported for %s (HTTP %s)", src_mac, resp.status_code)
            else:
                self.logger.warning("Service returned %s for attack report", resp.status_code)
        except requests.RequestException as exc:
            self.logger.error("Failed to report attack: %s", exc)

    def _blockchain_access_allowed(self, source_addr, target_addr):
        try:
            resp = requests.get(
                f"{self.service_url}/check_access/{source_addr}/{target_addr}",
                headers=self._headers(),
                timeout=3,
            )
            if resp.ok:
                return resp.json().get('access_granted', False)
        except requests.RequestException as exc:
            self.logger.error("Blockchain access check failed: %s", exc)
        return False

    # ------------------------------------------------------------------
    # OpenFlow event handlers
    # ------------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp = ev.msg.datapath
        ofp = dp.ofproto
        parser = dp.ofproto_parser

        # Table-miss: send unknown packets to controller
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        self._add_flow(dp, priority=0, match=match, actions=actions)
        self.logger.info("Switch %s connected, table-miss flow installed", dp.id)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        dp = msg.datapath
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]

        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        src_mac = eth.src
        dst_mac = eth.dst
        dpid = dp.id

        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        src_ip = ip_pkt.src if ip_pkt else None

        # --- DDoS detection ------------------------------------------------
        if self.ddos_enabled:
            key = (dpid, src_mac)
            now = time.time()

            if key in self.blocked:
                if now < self.blocked[key]:
                    return  # still blocked
                del self.blocked[key]

            if self._is_ddos(dpid, src_mac):
                self.logger.warning(
                    "DDoS: %s on dp=%s port=%s", src_mac, dpid, in_port
                )
                self._install_drop(dp, src_mac)
                self.blocked[key] = now + self.block_sec
                self._report_attack(dp, src_mac, src_ip, in_port)
                return

        # --- MAC learning and forwarding -----------------------------------
        self.mac_to_port[dpid][src_mac] = in_port

        if dst_mac in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst_mac]
        else:
            out_port = ofp.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        if out_port != ofp.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst_mac, eth_src=src_mac)
            self._add_flow(dp, priority=1, match=match, actions=actions,
                           idle_timeout=30, hard_timeout=60)

        data = msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None
        out = parser.OFPPacketOut(
            datapath=dp,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data,
        )
        dp.send_msg(out)
