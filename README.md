# 🛡️ PhishingGuard AI & Blockchain

Bu proje, yapay zeka (LLM) ve Blokzincir teknolojilerini birleştirerek kimlik avı (phishing) saldırılarını tespit eden ve doğrulanmış tehditleri merkeziyetsiz bir ağda raporlayan uçtan uca bir güvenlik çözümüdür.

## 🚀 Özellikler

-   **Hibrit Analiz:** Geleneksel kural tabanlı kontroller ile modern Makine Öğrenmesi (Random Forest) modellerini birleştirir.
-   **LLM Desteği:** Şüpheli URL'ler, yerel bir LLM (Ollama - Mistral) tarafından anlamsal analize tabi tutulur.
-   **Blockchain Kayıt Sistemi:** Tespit edilen kesin tehditler, değiştirilemez bir kanıt olarak Ethereum (Ganache) ağına kaydedilir.
-   **Modern Arayüz:** Kullanıcı dostu, karanlık mod destekli PyQt5 tabanlı masaüstü uygulaması.

## 🛠️ Teknoloji Yığını

* **Dil:** Python 3.12
* **Arayüz:** PyQt5
* **Yapay Zeka:** Scikit-learn (Random Forest), Ollama (Mistral-Akademik)
* **Blockchain:** Solidity, Web3.py, Ganache
* **Derleme:** Solcx

## 📦 Kurulum

### 1. Gereksinimler
- Python 3.12+
- [Ollama](https://ollama.ai/) (Mistral modeli yüklü olmalı)
- [Ganache](https://trufflesuite.com/ganache/) (Yerel blokzincir ağı için)

### 2. Projeyi Klonlayın
```bash
git clone [https://github.com/kullaniciadin/phishing-guard-ai.git](https://github.com/kullaniciadin/phishing-guard-ai.git)
cd phishing-guard-ai