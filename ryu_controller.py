#ryu
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet
from ryu.lib.packet import ethernet
from ryu.lib.packet import arp
from ryu.lib.packet import ipv4
import logging
import urllib.request
import urllib.error
import json
import time
import sys
import urllib3
import os
import yaml
from collections import defaultdict, deque

# Create logs directory if it doesn't exist
os.makedirs('logs', exist_ok=True)

# Disable SSL warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Set up logging
logging.basicConfig(
    level=logging.DEBUG,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler('logs/ryu_controller.log', mode='w')  # 'w' mode to overwrite previous logs
    ]
)

# Print startup message
print("\n=== Ryu Controller Starting ===")
print("Logs will be written to logs/ryu_controller.log")
print("===================================\n")

class SimpleSwitch(app_manager.RyuApp):   #Ryu application
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    # Device addresses
    CONTROLLER_ADDRESS = "0xc2D1aa6171c4C49fd8DE03f6dBcCF0ceAB7663AD"
    SWITCH1_ADDRESS = "0xfC5bB55048a6868E931fC657F6D3f9046BBd65f6"
    SWITCH2_ADDRESS = "0x4986F0f34D886E37C4c34BBd0fA70185c1277CCf"


    # Blockchain server configuration
    BLOCKCHAIN_SERVER = "http://127.0.0.1:5000"

    def __init__(self, *args, **kwargs):
        super(SimpleSwitch, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.packet_windows = defaultdict(deque)
        self.blocked_sources = {}
        self.last_attack_report = {}
        self.logger = logging.getLogger(__name__)
        self._load_config()
        self.logger.info("SimpleSwitch initialized")
        print("SimpleSwitch initialized")
        
        # Wait for blockchain server to be ready
        self._wait_for_blockchain_server()

    def _load_config(self, config_file='config.yml'):
        """Load network and blockchain server settings from config.yml."""
        try:
            with open(config_file, 'r') as f:
                config = yaml.safe_load(f)
        except Exception as e:
            self.logger.warning(f"Unable to load {config_file}; using built-in defaults: {e}")
            return

        network_config = config.get('network', {})
        server_config = config.get('blockchain_server', {})

        self.CONTROLLER_ADDRESS = network_config.get('controller', self.CONTROLLER_ADDRESS)
        self.SWITCH1_ADDRESS = network_config.get('switch1', self.SWITCH1_ADDRESS)
        self.SWITCH2_ADDRESS = network_config.get('switch2', self.SWITCH2_ADDRESS)
        self.SDN_AUTHORITY_ADDRESS = network_config.get(
            'sdn_authority',
            "0xCBE92A3CD0aC44Bc7181AB8FF46ce081c85635e0"
        )

        host = server_config.get('host', '127.0.0.1')
        port = server_config.get('port', 5000)
        client_host = '127.0.0.1' if host in ('0.0.0.0', '::') else host
        self.BLOCKCHAIN_SERVER = f"http://{client_host}:{port}"

        ddos_config = config.get('security', {}).get('ddos', {})
        self.ddos_enabled = ddos_config.get('enabled', True)
        self.ddos_packet_threshold = int(ddos_config.get('packet_in_threshold', 100))
        self.ddos_window_seconds = int(ddos_config.get('window_seconds', 10))
        self.ddos_block_seconds = int(ddos_config.get('block_seconds', 60))
        self.ddos_report_to_service = ddos_config.get('report_to_service', True)
        self.ddos_report_cooldown = int(ddos_config.get('report_cooldown_seconds', 30))

    def _wait_for_blockchain_server(self, max_retries=5, retry_delay=2):
        """Wait for the blockchain server to be ready"""
        self.logger.info(f"Attempting to connect to blockchain server at {self.BLOCKCHAIN_SERVER}")
        print(f"\n=== Connecting to Blockchain Server ===")
        print(f"Server URL: {self.BLOCKCHAIN_SERVER}")
        for i in range(max_retries):
            try:
                self.logger.debug(f"Making health check request to {self.BLOCKCHAIN_SERVER}/health")
                print(f"Attempt {i+1}/{max_retries}...")
                with urllib.request.urlopen(f'{self.BLOCKCHAIN_SERVER}/health') as response:
                    data = json.loads(response.read().decode())
                    self.logger.debug(f"Health check response: {data}")
                    print(f"Response: {data}")
                    if response.getcode() == 200 and data.get('web3_connected', False):
                        self.logger.info("Blockchain server is ready and connected to Web3")
                        print("Blockchain server is ready and connected to Web3")
                        return
                    else:
                        self.logger.warning(f"Blockchain server responded but Web3 not connected: {data}")
                        print(f"Warning: Blockchain server responded but Web3 not connected: {data}")
            except urllib.error.URLError as e:
                self.logger.warning(f"Blockchain server not ready, attempt {i+1}/{max_retries}: {e}")
                print(f"Warning: Blockchain server not ready, attempt {i+1}/{max_retries}: {e}")
            except json.JSONDecodeError as e:
                self.logger.warning(f"Invalid JSON response from blockchain server: {e}")
                print(f"Warning: Invalid JSON response from blockchain server: {e}")
            except Exception as e:
                self.logger.warning(f"Unexpected error checking blockchain server: {e}")
                print(f"Warning: Unexpected error checking blockchain server: {e}")
            time.sleep(retry_delay)
        self.logger.error("Failed to connect to blockchain server after maximum retries")
        print("Error: Failed to connect to blockchain server after maximum retries")

    def _make_request(self, url):
        """Make an HTTP request and return the JSON response"""
        self.logger.debug(f"Making request to: {url}")
        print(f"\nMaking request to: {url}")
        try:
            with urllib.request.urlopen(url) as response:
                data = json.loads(response.read().decode())
                self.logger.debug(f"Response from {url}: {data}")
                print(f"Response: {data}")
                if response.getcode() == 200:
                    return data
                self.logger.error(f"Request failed with status code: {response.getcode()}")
                print(f"Error: Request failed with status code: {response.getcode()}")
                return None
        except urllib.error.HTTPError as e:
            try:
                error_data = json.loads(e.read().decode())
                self.logger.error(f"HTTP Error {e.code}: {error_data}")
                print(f"HTTP Error {e.code}: {error_data}")
            except:
                self.logger.error(f"HTTP Error {e.code}: {e.reason}")
                print(f"HTTP Error {e.code}: {e.reason}")
            return None
        except (urllib.error.URLError, json.JSONDecodeError) as e:
            self.logger.error(f"Error making request to {url}: {e}")
            print(f"Error making request to {url}: {e}")
            return None
        except Exception as e:
            self.logger.error(f"Unexpected error in _make_request: {e}")
            print(f"Unexpected error in _make_request: {e}")
            return None

    def _post_json(self, url, payload):
        """Send a JSON POST request and return the JSON response."""
        try:
            data = json.dumps(payload).encode("utf-8")
            request = urllib.request.Request(
                url,
                data=data,
                headers={"Content-Type": "application/json"},
                method="POST"
            )
            with urllib.request.urlopen(request, timeout=2) as response:
                return json.loads(response.read().decode())
        except Exception as e:
            self.logger.warning(f"Failed to POST security event to {url}: {e}")
            return None

    def check_access(self, src_address, dst_address):
        """Check if access is allowed between two devices"""
        try:
            self.logger.info(f"Checking access from {src_address} to {dst_address}")
            print(f"\n=== Checking Access ===")
            print(f"From: {src_address}")
            print(f"To: {dst_address}")
            url = f'{self.BLOCKCHAIN_SERVER}/check_access/{src_address}/{dst_address}'
            response = self._make_request(url)
            if response and 'access_granted' in response:
                result = response['access_granted']
                self.logger.info(f"Access check result: {result}")
                print(f"Access granted: {result}")
                return result
            self.logger.error("Invalid response format from access check")
            print("Error: Invalid response format from access check")
            return False
        except Exception as e:
            self.logger.error(f"Unexpected error in check_access: {e}")
            print(f"Error in check_access: {e}")
            return False

    def check_certificate(self, address):
        """Check if a device's certificate is valid"""
        try:
            self.logger.info(f"Checking certificate for {address}")
            print(f"\n=== Checking Certificate ===")
            print(f"Address: {address}")
            url = f'{self.BLOCKCHAIN_SERVER}/check_certificate/{address}'
            response = self._make_request(url)
            if response and 'certificate_valid' in response:
                result = response['certificate_valid']
                self.logger.info(f"Certificate check result: {result}")
                print(f"Certificate valid: {result}")
                return result
            self.logger.error("Invalid response format from certificate check")
            print("Error: Invalid response format from certificate check")
            return False
        except Exception as e:
            self.logger.error(f"Unexpected error in check_certificate: {e}")
            print(f"Error in check_certificate: {e}")
            return False

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        self.logger.info("Switch %s connected", datapath.id)
        print(f"\n=== Switch {datapath.id} Connected ===")

        # Only check the SDN authority certificate (not the switch)
        sdn_authority_address = self.SDN_AUTHORITY_ADDRESS
        self.logger.info(f"Checking certificate for SDN authority: {sdn_authority_address}")
        print(f"Checking certificate for SDN authority: {sdn_authority_address}")
        if not self.check_certificate(sdn_authority_address):
            self.logger.error("SDN authority certificate is not valid")
            print("Error: SDN authority certificate is not valid")
            return

        # Install table-miss flow entry
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                        ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)
        self.logger.info("Installed table-miss flow entry for switch %s", datapath.id)
        print(f"Installed table-miss flow entry for switch {datapath.id}")

    def add_flow(self, datapath, priority, match, actions, idle_timeout=0, hard_timeout=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS,
                                           actions)]
        mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                              match=match, instructions=inst,
                              idle_timeout=idle_timeout,
                              hard_timeout=hard_timeout)
        datapath.send_msg(mod)
        self.logger.debug(f"Added flow rule: priority={priority}, match={match}, actions={actions}")
        print(f"Added flow rule: priority={priority}, match={match}, actions={actions}")

    def _extract_ipv4_src(self, pkt):
        pkt_ipv4 = pkt.get_protocol(ipv4.ipv4)
        return pkt_ipv4.src if pkt_ipv4 else None

    def _is_source_blocked(self, datapath, src_mac):
        block_key = (datapath.id, src_mac)
        block_until = self.blocked_sources.get(block_key)
        if not block_until:
            return False

        now = time.time()
        if now >= block_until:
            self.blocked_sources.pop(block_key, None)
            return False
        return True

    def _install_source_drop(self, datapath, src_mac):
        parser = datapath.ofproto_parser
        match = parser.OFPMatch(eth_src=src_mac)
        self.add_flow(
            datapath,
            priority=100,
            match=match,
            actions=[],
            hard_timeout=self.ddos_block_seconds
        )

    def _report_attack(self, datapath, in_port, src_mac, src_ip, packet_count, block_until):
        if not self.ddos_report_to_service:
            return

        now = time.time()
        report_key = (datapath.id, src_mac)
        last_report = self.last_attack_report.get(report_key, 0)
        if now - last_report < self.ddos_report_cooldown:
            return
        self.last_attack_report[report_key] = now

        payload = {
            "source_mac": src_mac,
            "source_ip": src_ip,
            "datapath_id": datapath.id,
            "in_port": in_port,
            "reason": "packet_in_rate_limit_exceeded",
            "packet_count": packet_count,
            "window_seconds": self.ddos_window_seconds,
            "block_seconds": self.ddos_block_seconds,
            "block_until": int(block_until),
            "nonce": int(now),
        }
        self._post_json(f"{self.BLOCKCHAIN_SERVER}/security/report_attack", payload)

    def _check_ddos_and_mitigate(self, datapath, in_port, src_mac, src_ip):
        if not self.ddos_enabled:
            return False

        if self._is_source_blocked(datapath, src_mac):
            self._install_source_drop(datapath, src_mac)
            return True

        now = time.time()
        window_key = (datapath.id, src_mac)
        timestamps = self.packet_windows[window_key]
        timestamps.append(now)

        while timestamps and now - timestamps[0] > self.ddos_window_seconds:
            timestamps.popleft()

        packet_count = len(timestamps)
        if packet_count <= self.ddos_packet_threshold:
            return False

        block_until = now + self.ddos_block_seconds
        self.blocked_sources[window_key] = block_until
        self._install_source_drop(datapath, src_mac)
        self._report_attack(datapath, in_port, src_mac, src_ip, packet_count, block_until)

        message = (
            f"DDoS mitigation: blocked {src_mac} on switch {datapath.id} "
            f"for {self.ddos_block_seconds}s after {packet_count} PacketIn events "
            f"in {self.ddos_window_seconds}s"
        )
        self.logger.warning(message)
        print(message)
        return True

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]
        pkt_arp = pkt.get_protocol(arp.arp)
        src = eth.src
        dst = eth.dst
        src_ip = self._extract_ipv4_src(pkt)

        if self._check_ddos_and_mitigate(datapath, in_port, src, src_ip):
            return

        # Always flood ARP packets before any access control logic
        if pkt_arp:
            actions = [parser.OFPActionOutput(ofproto.OFPP_FLOOD)]
            out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                      in_port=in_port, actions=actions, data=msg.data)
            datapath.send_msg(out)
            return

        # Skip logging for IPv6 multicast packets
        if dst.startswith('33:33'):
            return

        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})

        # Learn a mac address to avoid FLOOD next time
        self.mac_to_port[dpid][src] = in_port

        # Find the output port for the destination MAC
        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        # Determine if src and dst are on the same switch
        src_port = self.mac_to_port[dpid][src]
        dst_port = self.mac_to_port[dpid].get(dst, None)

        # If both MACs are known by this datapath, they are local to this switch.
        if dst_port is not None:
            allow = True
        else:
            # Inter-switch traffic: check access between switches
            if dpid == 1:
                # Traffic from s1 to s2
                allow = self.check_access(self.SWITCH1_ADDRESS, self.SWITCH2_ADDRESS)
            elif dpid == 2:
                # Traffic from s2 to s1
                allow = self.check_access(self.SWITCH2_ADDRESS, self.SWITCH1_ADDRESS)
            else:
                allow = False

        if not allow:
            # Access denied: install drop rule
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst)
            actions = []
            self.add_flow(datapath, 2, match, actions)
            self.logger.info(f"Access denied: drop rule installed for {src} -> {dst}")
            print(f"Access denied: drop rule installed for {src} -> {dst}")
            return

        actions = [parser.OFPActionOutput(out_port)]

        # Install a flow to avoid packet_in next time
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst)
            self.add_flow(datapath, 1, match, actions)
            self.logger.info(f"Flow entry added for {src} -> {dst} via port {out_port}")
            print(f"Flow entry added for {src} -> {dst} via port {out_port}")

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

        
