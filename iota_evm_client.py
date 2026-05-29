#print('hello')
#Load SecurityMonitor.json ABI
#Add check_dos_protection() method
#Add record_action() method — sends transaction to blockchain
import json
import yaml
from web3 import Web3
import logging
import os

class Blockchain:
    def __init__(self, config_file='config.yml'):
        # Set up logging first
        logging.basicConfig(
            level=logging.INFO,  # Changed to INFO for general logs
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        self.logger = logging.getLogger(__name__)

        # Load configuration
        try:
            with open(config_file, 'r') as f:
                self.config = yaml.safe_load(f)
            self.logger.info(f"Configuration loaded successfully from {config_file}")
        except FileNotFoundError:
            self.logger.error(f"Config file not found at {config_file}")
            raise
        except Exception as e:
            self.logger.error(f"Failed to load config from {config_file}: {str(e)}")
            raise

        # Initialize Web3.
        try:
            ssl_verify = self.config['blockchain'].get('ssl_verify', True)
            provider = Web3.HTTPProvider(
                self.config['blockchain']['iota_evm_url'],
                request_kwargs={'verify': ssl_verify}
            )
            self.web3 = Web3(provider)
            
            if not self.web3.is_connected():
                raise Exception("Failed to connect to IOTA EVM")
            self.logger.info("Connected to IOTA EVM successfully")
        except Exception as e:
            self.logger.error(f"Failed to connect to IOTA EVM at {self.config['blockchain']['iota_evm_url']}: {str(e)}")
            raise

        # Contract addresses
        self.access_control_address = self.config['blockchain']['contract_address']
        self.authority_contract_address = self.config['blockchain']['authority_contract_address']
        self.security_monitor_address = self.config['blockchain']['SecurityMonitor_address']
        self.owner_private_key = os.getenv('IOTA_EVM_OWNER_PRIVATE_KEY')

        # Load ABI files and initialize contracts
        try:
            with open(r'abi/AccessControl.json', 'r') as f:
                self.access_control_abi = json.load(f)
            self.access_control = self.web3.eth.contract(
                address=self.web3.to_checksum_address(self.access_control_address),
                abi=self.access_control_abi
            )
            self.logger.info(f"AccessControl contract initialized at {self.access_control_address}")
        except FileNotFoundError:
            self.logger.error("AccessControl.json not found. Make sure it's in the abi directory.")
            raise
        except Exception as e:
            self.logger.error(f"Failed to load AccessControl ABI or initialize contract: {str(e)}")
            raise

        try:
            with open(r'abi/Authority.json', 'r') as f:
                self.authority_abi = json.load(f)
            self.authority_contract = self.web3.eth.contract(
                address=self.web3.to_checksum_address(self.authority_contract_address),
                abi=self.authority_abi
            )
            self.logger.info(f"Authority contract initialized at {self.authority_contract_address}")
        except FileNotFoundError:
            self.logger.error("Authority.json not found. Make sure it's in the abi directory.")
            raise
        except Exception as e:
            self.logger.error(f"Failed to load Authority ABI or initialize contract: {str(e)}")
            raise
         # Load SecurityMonitor (Attacks.sol)
        try:
            with open(r'abi/SecurityMonitor.json', 'r') as f:
                self.security_monitor_abi = json.load(f)
            self.security_monitor = self.web3.eth.contract(
                address=self.web3.to_checksum_address(self.security_monitor_address),
                abi=self.security_monitor_abi
            )
            self.logger.info(f"SecurityMonitor contract initialized at {self.security_monitor_address}")
        except FileNotFoundError:
            self.logger.error("SecurityMonitor.json not found.")
            raise
        except Exception as e:
            self.logger.error(f"Failed to load SecurityMonitor: {str(e)}")
            raise


        self.network = self.config['network']
        self.owner = self.web3.to_checksum_address(self.network['sdn_authority'])

        if self.owner_private_key:
            derived = self.web3.eth.account.from_key(self.owner_private_key).address
            if derived.lower() != self.owner.lower():
                self.logger.warning(
                    f"IOTA_EVM_OWNER_PRIVATE_KEY derives {derived} but "
                    f"config.network.sdn_authority is {self.owner} — transactions will be sent from {derived}"
                )

    def is_connected(self):
        return self.web3.is_connected()

    def check_certificate_validity(self, address=None):
        try:
            if address is None:
                address = self.network['sdn_authority']
            address = self.web3.to_checksum_address(address)
            result = self.authority_contract.functions.isCertificateValid(address).call()
            self.logger.info(f"Certificate validity check for {address}: {result}")
            return result
        except Exception as e:
            self.logger.error(f"Error checking certificate validity for {address}: {str(e)}")
            return False

    def check_access(self, source, target):
        try:
            source = self.web3.to_checksum_address(source)
            target = self.web3.to_checksum_address(target)
            result = self.access_control.functions.checkAccess(source, target).call()
            self.logger.info(f"Access check from {source} to {target}: {result}")
            return result
        except Exception as e:
            self.logger.error(f"Error checking access from {source} to {target}: {str(e)}")
            return False

    def record_security_action(self, device_address, nonce):
        """Optionally record a security action on-chain.

        This requires IOTA_EVM_OWNER_PRIVATE_KEY to be set and the target device
        to be authorized in the deployed SecurityMonitor contract.
        """
        if not self.owner_private_key:
            return {
                "recorded": False,
                "reason": "IOTA_EVM_OWNER_PRIVATE_KEY is not set"
            }

        try:
            device_address = self.web3.to_checksum_address(device_address)
            account = self.web3.eth.account.from_key(self.owner_private_key)
            tx = self.security_monitor.functions.performAction(
                device_address,
                int(nonce)
            ).build_transaction({
                "from": account.address,
                "nonce": self.web3.eth.get_transaction_count(account.address),
                "gas": 200000,
                "gasPrice": self.web3.eth.gas_price,
            })
            signed_tx = self.web3.eth.account.sign_transaction(tx, self.owner_private_key)
            raw_tx = getattr(signed_tx, "rawTransaction", None) or signed_tx.raw_transaction
            tx_hash = self.web3.eth.send_raw_transaction(raw_tx)
            tx_hash_hex = self.web3.to_hex(tx_hash)
            self.logger.info(f"Security action recorded on-chain: {tx_hash_hex}")
            return {
                "recorded": True,
                "tx_hash": tx_hash_hex
            }
        except Exception as e:
            self.logger.error(f"Error recording security action for {device_address}: {str(e)}")
            return {
                "recorded": False,
                "reason": str(e)
            }

    def get_addresses(self):
        return self.network
