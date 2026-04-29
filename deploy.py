import json
from solcx import compile_standard, install_solc
from web3 import Web3

# 1. Solidity sürümünü otomatik indir/kur
install_solc("0.8.0")

# 2. Kontratı oku
with open("./contracts/PhishingRegistry.sol", "r", encoding="utf-8") as file:
    contract_source = file.read()

# 3. Derleme (Compile)
compiled_sol = compile_standard(
    {
        "language": "Solidity",
        "sources": {"PhishingRegistry.sol": {"content": contract_source}},
        "settings": {"outputSelection": {"*": {"*": ["abi", "evm.bytecode"]}}},
    },
    solc_version="0.8.0",
)

# 4. ABI ve Bytecode ayıklama
abi = compiled_sol["contracts"]["PhishingRegistry.sol"]["PhishingRegistry"]["abi"]
bytecode = compiled_sol["contracts"]["PhishingRegistry.sol"]["PhishingRegistry"]["evm"]["bytecode"]["object"]

# 5. Ganache Bağlantısı
w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:7545"))
my_address = "YOUR_ADDRESS" # Ganache'daki ilk adresin
private_key = "YOUR_PRIVATE_KEY" # Ganache'da anahtar simgesinden aldığın kod

# 6. Kontratı Ağa Fırlat (Deploy)
PhishingContract = w3.eth.contract(abi=abi, bytecode=bytecode)
nonce = w3.eth.get_transaction_count(my_address)

transaction = PhishingContract.constructor().build_transaction({
    "chainId": 1337, "from": my_address, "nonce": nonce, "gasPrice": w3.eth.gas_price
})

signed_txn = w3.eth.account.sign_transaction(transaction, private_key=private_key)
tx_hash = w3.eth.send_raw_transaction(signed_txn.raw_transaction)
receipt = w3.eth.wait_for_transaction_receipt(tx_hash)

print("-" * 30)
print(f"✅ KONTRAT YÜKLENDİ!")
print(f"📍 Adres: {receipt.contractAddress}")
print(f"📄 ABI: (Bu listeyi kopyalayıp blockchain.py içine yapıştır)\n{json.dumps(abi)}")
print("-" * 30)
