import json
from web3 import Web3


class BlockchainService:
    def __init__(self):
        # 1. Ganache bağlantısı (RPC Server)
        self.w3 = Web3(Web3.HTTPProvider('http://localhost:7545'))
        
        # 2. Senin kontrat adresin
        self.contract_address = "YOUR_CONTRACT_ADDRESS_HERE"  # Lütfen gerçek kontrat adresini buraya ekleyin
        
        # 3. Senin ABI bilgin (Düzeltildi)
        self.abi = json.loads('''[{"anonymous": false, "inputs": [{"indexed": false, "internalType": "string", "name": "url", "type": "string"}, {"indexed": false, "internalType": "address", "name": "reportedBy", "type": "address"}], "name": "NewPhishingReported", "type": "event"}, {"inputs": [{"internalType": "uint256", "name": "", "type": "uint256"}], "name": "allRecordHashes", "outputs": [{"internalType": "bytes32", "name": "", "type": "bytes32"}], "stateMutability": "view", "type": "function"}, {"inputs": [], "name": "getRecordCount", "outputs": [{"internalType": "uint256", "name": "", "type": "uint256"}], "stateMutability": "view", "type": "function"}, {"inputs": [{"internalType": "bytes32", "name": "", "type": "bytes32"}], "name": "records", "outputs": [{"internalType": "string", "name": "url", "type": "string"}, {"internalType": "string", "name": "reason", "type": "string"}, {"internalType": "uint256", "name": "timestamp", "type": "uint256"}, {"internalType": "address", "name": "reportedBy", "type": "address"}], "stateMutability": "view", "type": "function"}, {"inputs": [{"internalType": "string", "name": "_url", "type": "string"}, {"internalType": "string", "name": "_reason", "type": "string"}], "name": "reportPhishing", "outputs": [], "stateMutability": "nonpayable", "type": "function"}]''')
        
        # 4. Senin cüzdan bilgilerin
        self.account_address = "YOUR_ACCOUNT_ADDRESS_HERE"  # Lütfen gerçek cüzdan adresini buraya ekleyin
        self.private_key = "YOUR_PRIVATE_KEY_HERE"  # Lütfen gerçek private key'i buraya ekleyin

    def report_to_blockchain(self, url, reason):
        """Blockchain'e rapor gönderir."""
        if not self.w3.is_connected():
            return "Bağlantı Hatası: Blockchain ağına bağlanılamadı."

        # Kontrat nesnesini oluştur
        contract = self.w3.eth.contract(address=self.contract_address, abi=self.abi)
        
        # İşlem numarasını (nonce) al
        nonce = self.w3.eth.get_transaction_count(self.account_address)
        
        # İşlemi oluştur (ChainID 1337 olarak ayarlandı)
        txn = contract.functions.reportPhishing(url, reason).build_transaction({
            'chainId': 1337,
            'gas': 2000000,
            'gasPrice': self.w3.to_wei('50', 'gwei'),
            'nonce': nonce,
        })

        # İşlemi imzala (Private Key ile)
        signed_txn = self.w3.eth.account.sign_transaction(txn, private_key=self.private_key)
        
        # İmzalı işlemi gönder (raw_transaction kullanıldı)
        tx_hash = self.w3.eth.send_raw_transaction(signed_txn.raw_transaction)
        
        # Hash değerini döndür
        return self.w3.to_hex(tx_hash)