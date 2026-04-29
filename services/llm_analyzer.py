import re
import json
import requests
from urllib.parse import urlparse
from dataclasses import dataclass, field
from typing import Optional


# ─────────────────────────────────────────────
# Sabitler
# ─────────────────────────────────────────────

OLLAMA_URL = "http://localhost:11434/api/generate"
DEFAULT_MODEL = "mistral-akademik:latest"

SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top",
    ".click", ".link", ".work", ".party", ".review",
}

BRAND_KEYWORDS = {
    "paypal", "paypa1", "paypai",
    "apple", "icloud", "appleid",
    "google", "gmail", "g00gle",
    "microsoft", "micros0ft", "outlook",
    "amazon", "amaz0n",
    "netflix", "netf1ix",
    "facebook", "faceb00k",
    "instagram", "twitter",
    "bank", "secure", "verify", "login",
    "account", "update", "suspended",
}

# ─── Bağlamsal ağırlıklar ────────────────────────────────────────────────────
# Tek başına zararsız olan kelimeler düşük puan alır.
# Bunlar ANCAK başka risk faktörleriyle birleşince tehlikeli hale gelir.
KEYWORD_WEIGHTS = {
    # Neredeyse her sitede olan, tek başına anlamsız
    "login":       2,
    "signin":      2,
    "account":     2,
    "secure":      3,
    "update":      3,
    "confirm":     3,
    "verify":      4,
    # Daha nadir ama yine meşru sitelerde de olabilir
    "banking":     5,
    "password":    5,
    "credential":  6,
    # Bunlar genellikle şüpheli
    "suspended":   8,
    "urgent":      7,
    "alert":       5,
    "winner":      9,
    "prize":       8,
    "free":        4,
    "click":       4,
    "limited":     5,
    "offer":       3,
}

# Bilinen güvenli domainler — bunlar hiçbir zaman phishing olarak işaretlenmez
TRUSTED_DOMAINS = {
    "google.com", "gmail.com", "youtube.com", "google.com.tr",
    "facebook.com", "instagram.com", "twitter.com", "x.com",
    "linkedin.com", "microsoft.com", "office.com", "outlook.com",
    "live.com", "apple.com", "icloud.com",
    "amazon.com", "amazon.com.tr",
    "paypal.com",
    "netflix.com",
    "github.com", "gitlab.com",
    "wikipedia.org",
}

# Suffix olarak güvenli olan TLD'ler (gov.tr, edu.tr gibi)
TRUSTED_DOMAIN_SUFFIXES = {
    ".gov.tr", ".edu.tr", ".bel.tr", ".k12.tr",
    ".gov", ".edu", ".mil",
}


# ─────────────────────────────────────────────
# Veri yapıları
# ─────────────────────────────────────────────

@dataclass
class URLFeatures:
    """Analiz edilmeden önce URL'den çıkarılan heuristic özellikler."""
    raw_url: str
    scheme: str
    domain: str
    subdomain: str
    path: str
    query_params: str
    has_ip_address: bool
    has_suspicious_tld: bool
    has_brand_impersonation: bool
    suspicious_keywords: list[str]
    keyword_context_score: int   # Bağlamsal ağırlıklı keyword skoru
    domain_length: int
    hyphen_count: int
    digit_count: int
    subdomain_depth: int
    is_trusted_domain: bool      # Whitelist kontrolü


@dataclass
class AnalysisResult:
    """LLM analizinin tam sonucu."""
    url: str
    risk_level: str           # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    risk_score: int           # 0-100
    is_phishing: bool
    confidence: str           # "LOW" | "MEDIUM" | "HIGH"
    reasons: list[str]        # Tespit edilen risk faktörleri
    recommendation: str       # Kullanıcıya öneri
    should_report: bool       # Blockchain'e gönderilmesi öneriliyor mu?
    raw_llm_response: str     # Debug için ham LLM çıktısı
    features: Optional[URLFeatures] = field(default=None)


# ─────────────────────────────────────────────
# Ana Analizör Sınıfı
# ─────────────────────────────────────────────

class LLMAnalyzer:
    """
    URL'leri Ollama + Mistral kullanarak phishing açısından analiz eder.
    Tamamen local çalışır, API key veya internet bağlantısı gerekmez.
    """

    RISK_THRESHOLDS = {
        "LOW":      (0,  30),
        "MEDIUM":   (31, 60),
        "HIGH":     (61, 85),
        "CRITICAL": (86, 100),
    }

    def __init__(self, model: str = DEFAULT_MODEL, ollama_url: str = OLLAMA_URL):
        self.model = model
        self.ollama_url = ollama_url
        self._check_ollama()

    # -- Bağlantı kontrolü -------------------

    def _check_ollama(self) -> None:
        try:
            resp = requests.get("http://localhost:11434", timeout=3)
            if resp.status_code == 200:
                print(f"✅ Ollama bağlantısı başarılı. Model: {self.model}")
        except requests.exceptions.ConnectionError:
            raise RuntimeError(
                "❌ Ollama çalışmıyor! Terminalde 'ollama serve' komutunu çalıştır."
            )

    # -- Genel giriş noktası -----------------

    def analyze(self, url: str) -> AnalysisResult:
        url = self._normalize_url(url)
        features = self._extract_features(url)

        # Whitelist'teki domainler için LLM'i hiç çağırma
        if features.is_trusted_domain:
            return self._trusted_result(url, features)

        prompt = self._build_prompt(url, features)
        raw_response = self._call_llm(prompt)
        result = self._parse_response(raw_response, url, features)
        return result

    def analyze_batch(self, urls: list[str]) -> list[AnalysisResult]:
        return [self.analyze(url) for url in urls]

    # -- URL ön işleme -----------------------

    def _normalize_url(self, url: str) -> str:
        url = url.strip()
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        return url

    def _is_trusted(self, domain: str) -> bool:
        """
        Domain'in whitelist'te olup olmadığını veya
        güvenli bir suffix taşıyıp taşımadığını kontrol eder.

        Örnekler:
          mail.google.com   → google.com whitelist'te → güvenli
          accounts.paypal.com → paypal.com whitelist'te → güvenli
          okul.edu.tr       → .edu.tr suffix'i → güvenli
          paypa1-login.com  → hiçbiri eşleşmiyor → şüpheli
        """
        # Tam eşleşme veya subdomain kontrolü
        for trusted in TRUSTED_DOMAINS:
            if domain == trusted or domain.endswith("." + trusted):
                return True

        # Suffix kontrolü (gov.tr, edu.tr vb.)
        for suffix in TRUSTED_DOMAIN_SUFFIXES:
            if domain.endswith(suffix):
                return True

        return False

    def _extract_features(self, url: str) -> URLFeatures:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        # Port varsa temizle (google.com:443 → google.com)
        domain = domain.split(":")[0]
        path   = parsed.path.lower()
        query  = parsed.query.lower()
        full   = (domain + path + query).lower()

        parts = domain.split(".")
        subdomain_depth = max(0, len(parts) - 2)
        subdomain = ".".join(parts[:-2]) if subdomain_depth > 0 else ""

        has_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain))

        tld = "." + parts[-1] if parts else ""
        has_suspicious_tld = tld in SUSPICIOUS_TLDS

        is_trusted = self._is_trusted(domain)

        # Marka taklidi: sadece trusted olmayan domainlerde anlam taşır
        has_brand = (not is_trusted) and any(brand in full for brand in BRAND_KEYWORDS)

        # ── Bağlamsal keyword skoru ──────────────────────────────────────────
        # Temel kural: güvenilir domain'de keyword skoru 0'dır.
        # Şüpheli domainlerde:
        #   - Keyword puanları toplanır
        #   - Ama bu toplam başka risk faktörlerine göre ölçeklenir
        found_keywords = [kw for kw in KEYWORD_WEIGHTS if kw in full]
        raw_kw_score   = sum(KEYWORD_WEIGHTS[kw] for kw in found_keywords)

        # Risk çarpanı: keyword skoru tek başına değil, diğer faktörlerle büyür
        risk_multiplier = 1.0
        if has_ip:              risk_multiplier += 0.8
        if has_suspicious_tld:  risk_multiplier += 0.6
        if has_brand:           risk_multiplier += 0.5
        if subdomain_depth > 2: risk_multiplier += 0.3

        # Maksimum keyword katkısı 30 puanla sınırlanır (skoru domine etmesin)
        kw_context_score = min(30, int(raw_kw_score * risk_multiplier)) if not is_trusted else 0

        return URLFeatures(
            raw_url=url,
            scheme=parsed.scheme,
            domain=domain,
            subdomain=subdomain,
            path=path,
            query_params=query,
            has_ip_address=has_ip,
            has_suspicious_tld=has_suspicious_tld,
            has_brand_impersonation=has_brand,
            suspicious_keywords=found_keywords,
            keyword_context_score=kw_context_score,
            domain_length=len(domain),
            hyphen_count=domain.count("-"),
            digit_count=sum(c.isdigit() for c in domain),
            subdomain_depth=subdomain_depth,
            is_trusted_domain=is_trusted,
        )

    # -- Whitelist sonucu --------------------

    def _trusted_result(self, url: str, features: URLFeatures) -> AnalysisResult:
        """Whitelist'teki domainler için anında güvenli sonuç döndürür."""
        return AnalysisResult(
            url=url,
            risk_level="LOW",
            risk_score=0,
            is_phishing=False,
            confidence="HIGH",
            reasons=["Domain bilinen ve güvenilir bir hizmet sağlayıcısına ait."],
            recommendation="Bu URL güvenilir görünüyor. Normal kullanıma devam edebilirsiniz.",
            should_report=False,
            raw_llm_response="[Whitelist eşleşmesi — LLM çağrılmadı]",
            features=features,
        )

    # -- LLM prompt --------------------------

    def _build_prompt(self, url: str, f: URLFeatures) -> str:
        """
        Yapılandırılmış, JSON çıktısı isteyen prompt oluşturur.
        
        Kritik değişiklik: Prompt'a bağlamsal skor ve whitelist bilgisi eklendi.
        LLM'e "login gibi kelimeler tek başına şüphe değildir" açıkça söyleniyor.
        """
        heuristic_block = (
            f"Ön analiz (heuristic):\n"
            f"- Alan adı: {f.domain}\n"
            f"- Alt alan adı: {f.subdomain or 'yok'} (derinlik: {f.subdomain_depth})\n"
            f"- IP adresi mi: {'EVET' if f.has_ip_address else 'Hayır'}\n"
            f"- Şüpheli TLD: {'EVET' if f.has_suspicious_tld else 'Hayır'}\n"
            f"- Marka taklidi belirtisi: {'EVET' if f.has_brand_impersonation else 'Hayır'}\n"
            f"- Bulunan kelimeler: {', '.join(f.suspicious_keywords) or 'yok'}\n"
            f"- Bağlamsal keyword riski (0-30): {f.keyword_context_score}\n"
            f"- Alan uzunluğu: {f.domain_length} karakter\n"
            f"- Tire sayısı: {f.hyphen_count}\n"
            f"- Rakam sayısı (alan adında): {f.digit_count}\n"
        )

        return (
            "Sen bir siber güvenlik uzmanısın. Aşağıdaki URL'yi phishing (kimlik avı) "
            "açısından analiz et.\n\n"
            f"URL: {url}\n\n"
            f"{heuristic_block}\n"
            "ÖNEMLİ KURALLAR — bunlara kesinlikle uy:\n"
            "- 'login', 'signin', 'account', 'secure' gibi kelimeler TEK BAŞINA şüphe göstergesi DEĞİLDİR.\n"
            "  Facebook, Google, Amazon gibi meşru siteler de bu kelimeleri kullanır.\n"
            "- 'prize', 'winner', 'free' gibi kelimeler de TEK BAŞINA yeterli kanıt değildir;\n"
            "  meşru çekiliş veya kampanya siteleri de bu kelimeleri içerebilir.\n"
            "- Phishing tespiti için bu kelimeler ANCAK şüpheli TLD, IP adresi, marka taklidi\n"
            "  veya anlamsız domain adı gibi BAŞKA risk faktörleriyle birleşince anlam kazanır.\n"
            "- 'Bağlamsal keyword riski' skoru ne kadar yüksekse, kelimeler o kadar tehlikeli bağlamdadır.\n\n"
            "Aşağıdaki kriterlere göre değerlendir:\n"
            "1. Alan adı sahteciliği (typosquatting, homoglyph saldırıları)\n"
            "2. Marka/kurum taklidi (paypa1, g00gle vb.)\n"
            "3. URL yapısındaki şüpheli desenler (anlamsız uzun domain, çok fazla tire)\n"
            "4. Yönlendirme ve gizleme teknikleri\n"
            "5. HTTPS kullanımı ve güvenilirlik\n"
            "6. Subdomain manipülasyonu\n"
            "7. Şüpheli path ve query parametreleri\n\n"
            "YALNIZCA aşağıdaki JSON formatında yanıt ver, başka hiçbir metin ekleme:\n\n"
            "{\n"
            '  "risk_score": <0 ile 100 arası tam sayı>,\n'
            '  "is_phishing": <true veya false>,\n'
            '  "confidence": "<LOW | MEDIUM | HIGH>",\n'
            '  "reasons": ["<risk faktörü 1>", "<risk faktörü 2>"],\n'
            '  "recommendation": "<kullanıcıya kısa ve net öneri>",\n'
            '  "should_report": <true veya false>\n'
            "}\n\n"
            "Kurallar:\n"
            "- risk_score 0 = tamamen güvenli, 100 = kesinlikle phishing\n"
            "- should_report true ise bu URL blockchain'e kaydedilmeyi hak ediyor\n"
            "- reasons listesi en az 1, en fazla 5 madde içermeli\n"
            "- recommendation Türkçe olmalı\n"
            "- Sadece JSON döndür, açıklama yazma"
        )

    # -- LLM çağrısı (Ollama) ----------------

    def _call_llm(self, prompt: str) -> str:
        try:
            response = requests.post(
                self.ollama_url,
                json={
                    "model": self.model,
                    "prompt": prompt,
                    "stream": False,
                    "options": {
                        "temperature": 0.1,
                        "top_p": 0.9,
                        "num_predict": 512,
                    }
                },
                timeout=120
            )
            response.raise_for_status()
            return response.json()["response"]

        except requests.exceptions.Timeout:
            raise RuntimeError(
                "Ollama zaman aşımı. Model yüklenmiş mi? 'ollama run mistral' dene."
            )
        except requests.exceptions.ConnectionError:
            raise RuntimeError(
                "Ollama bağlantısı kesildi. 'ollama serve' çalışıyor mu?"
            )
        except KeyError:
            raise RuntimeError("Ollama beklenmedik yanıt formatı döndürdü.")

    # -- Yanıt ayrıştırma --------------------

    def _parse_response(
        self, raw: str, url: str, features: URLFeatures
    ) -> AnalysisResult:
        try:
            cleaned = re.sub(r"```(?:json)?|```", "", raw).strip()
            match = re.search(r"\{.*\}", cleaned, re.DOTALL)
            if match:
                cleaned = match.group(0)

            data = json.loads(cleaned)

            score = max(0, min(100, int(data.get("risk_score", 50))))
            risk_level = self._score_to_level(score)

            return AnalysisResult(
                url=url,
                risk_level=risk_level,
                risk_score=score,
                is_phishing=bool(data.get("is_phishing", score > 60)),
                confidence=data.get("confidence", "MEDIUM").upper(),
                reasons=data.get("reasons", ["Analiz tamamlandı."]),
                recommendation=data.get("recommendation", "Dikkatli olun."),
                should_report=bool(data.get("should_report", score > 70)),
                raw_llm_response=raw,
                features=features,
            )

        except (json.JSONDecodeError, ValueError, KeyError):
            return AnalysisResult(
                url=url,
                risk_level="MEDIUM",
                risk_score=50,
                is_phishing=False,
                confidence="LOW",
                reasons=["Analiz ayrıştırılamadı, manuel inceleme önerilir."],
                recommendation="Bu URL'yi elle kontrol edin.",
                should_report=False,
                raw_llm_response=raw,
                features=features,
            )

    def _score_to_level(self, score: int) -> str:
        for level, (low, high) in self.RISK_THRESHOLDS.items():
            if low <= score <= high:
                return level
        return "HIGH"

    # -- Yardımcı: Sonucu yazdır -------------

    def print_result(self, result: AnalysisResult) -> None:
        icons = {"LOW": "✅", "MEDIUM": "⚠️", "HIGH": "🔴", "CRITICAL": "☠️"}
        icon = icons.get(result.risk_level, "❓")

        print("\n" + "=" * 55)
        print(f"  {icon}  PHİSHİNG ANALİZ SONUCU")
        print("=" * 55)
        print(f"  URL           : {result.url}")
        print(f"  Risk Seviyesi : {result.risk_level} ({result.risk_score}/100)")
        print(f"  Phishing mi   : {'EVET' if result.is_phishing else 'Hayır'}")
        print(f"  Güven         : {result.confidence}")
        print(f"  Blockchain    : {'Gönderilsin ✓' if result.should_report else 'Gerek yok'}")
        if result.features and not result.features.is_trusted_domain:
            print(f"  KW Bağlam Sk. : {result.features.keyword_context_score}/30")
        print("\n  Tespit Edilen Riskler:")
        for r in result.reasons:
            print(f"    - {r}")
        print(f"\n  Öneri: {result.recommendation}")
        print("=" * 55 + "\n")


# ─────────────────────────────────────────────
# Hızlı test — python llm_analyzer.py
# ─────────────────────────────────────────────

if __name__ == "__main__":
    TEST_URLS = [
        "https://paypa1-secure-login.tk/account/verify",      # CRITICAL beklenti
        "https://google.com/login",                           # LOW  (whitelist)
        "http://192.168.1.1/bank/login?redirect=paypal.com",  # HIGH (IP + bank)
        "https://amazon-update-account.xyz/confirm",          # HIGH (xyz TLD + marka)
        "https://net.mehmetakif.edu.tr/",                     # LOW  (edu.tr suffix)
        "https://facebook.com/login",                         # LOW  (whitelist)
        "https://kampanya-prize-kazan.tk/free-offer",         # CRITICAL beklenti
        "https://www.hepsiburada.com/kampanya",               # MEDIUM/LOW (meşru TR e-ticaret)
    ]

    analyzer = LLMAnalyzer()

    for url in TEST_URLS:
        print(f"🔍 Analiz ediliyor: {url}")
        result = analyzer.analyze(url)
        analyzer.print_result(result)