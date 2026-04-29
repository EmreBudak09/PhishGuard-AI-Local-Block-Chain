import sys
import threading
from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLineEdit, QPushButton, QLabel, QFrame, QScrollArea, QSizePolicy
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal, QTimer
from PyQt5.QtGui import QFont, QColor, QPalette

from services.llm_analyzer import LLMAnalyzer
from services.blockchain import BlockchainService

# ─── Renk Paleti ────────────────────────────────────────────────────────────
BG          = "#080B10"
BG_PANEL    = "#0D1117"
BG_CARD     = "#111820"
BG_CARD2    = "#131C24"
BORDER      = "#1A2535"
ACCENT      = "#00C896"
ACCENT_DIM  = "#0D2B22"
DANGER      = "#FF4D4D"
DANGER_DIM  = "#2B1111"
TEXT        = "#E8EDF5"
TEXT_MUTED  = "#6B7A8D"
TEXT_DIM    = "#3D4F60"

RISK_COLORS = {
    "LOW":      ("#00C896", "#0D2B22", "✔  GÜVENLİ"),
    "MEDIUM":   ("#F5A623", "#2B1E0A", "⚠  ORTA RİSK"),
    "HIGH":     ("#FF7850", "#2B1208", "▲  YÜKSEK RİSK"),
    "CRITICAL": ("#FF2E5B", "#2B0D15", "☠  KRİTİK TEHDİT"),
}

# ─── Yardımcılar ─────────────────────────────────────────────────────────────

def font(size, bold=False, mono=False):
    f = QFont("Consolas" if mono else "Segoe UI", size)
    f.setBold(bold)
    return f

def card_style(bg=BG_CARD, border=BORDER, radius=12):
    return f"background:{bg}; border:1px solid {border}; border-radius:{radius}px;"

def label_style(color=TEXT, bg="transparent"):
    return f"color:{color}; background:{bg}; border:none;"


class HLine(QFrame):
    def __init__(self, color=BORDER):
        super().__init__()
        self.setFrameShape(QFrame.HLine)
        self.setStyleSheet(f"background:{color}; border:none; max-height:1px; min-height:1px;")


class Tag(QLabel):
    def __init__(self, text, fg=TEXT_MUTED, bg=BG_CARD2):
        super().__init__(text)
        self.setFont(font(9, bold=True, mono=True))
        self.setAlignment(Qt.AlignCenter)
        self.setFixedHeight(22)
        self._set(fg, bg)

    def _set(self, fg, bg):
        self.setStyleSheet(f"color:{fg}; background:{bg}; border-radius:4px; padding:2px 10px; border:none;")

    def update_colors(self, fg, bg):
        self._set(fg, bg)


# ─── Worker İş Parçacıkları ───────────────────────────────────────────────────

class AnalysisWorker(QThread):
    step_signal = pyqtSignal(str)
    done_signal = pyqtSignal(object)
    err_signal  = pyqtSignal(str)

    def __init__(self, url, analyzer):
        super().__init__()
        self.url      = url
        self.analyzer = analyzer

    def run(self):
        try:
            self.step_signal.emit("URL ayrıştırılıyor...")
            self.step_signal.emit("Heuristic analiz yapılıyor...")
            self.step_signal.emit("LLM sorgulanıyor — lütfen bekleyin...")
            result = self.analyzer.analyze(self.url)
            self.step_signal.emit("Sonuç üretildi.")
            self.done_signal.emit(result)
        except Exception as e:
            self.err_signal.emit(str(e))


class BlockchainWorker(QThread):
    done_signal = pyqtSignal(str)
    err_signal  = pyqtSignal(str)

    def __init__(self, bc, url, reason):
        super().__init__()
        self.bc     = bc
        self.url    = url
        self.reason = reason

    def run(self):
        try:
            tx = self.bc.report_to_blockchain(self.url, self.reason)
            self.done_signal.emit(tx)
        except Exception as e:
            self.err_signal.emit(str(e))


# ─── Sonuç Paneli ────────────────────────────────────────────────────────────

class ResultPanel(QScrollArea):
    def __init__(self):
        super().__init__()
        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.NoFrame)
        self.setStyleSheet("background:transparent; border:none;")
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)

        self._container = QWidget()
        self._container.setStyleSheet("background:transparent;")
        self._layout = QVBoxLayout(self._container)
        self._layout.setContentsMargins(0, 0, 4, 0)
        self._layout.setSpacing(10)
        self.setWidget(self._container)

        self._bc      = None
        self._result  = None
        self._bc_wkr  = None

    def clear(self):
        while self._layout.count():
            item = self._layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

    def show_result(self, result, bc_service):
        self.clear()
        self._result = result
        self._bc     = bc_service

        lvl = result.risk_level
        color, dim, verdict = RISK_COLORS.get(lvl, (ACCENT, ACCENT_DIM, lvl))

        # ── Verdict ───────────────────────────────
        vcard = QFrame()
        vcard.setStyleSheet(card_style(bg=dim, border=color))
        vl = QVBoxLayout(vcard)
        vl.setContentsMargins(20, 16, 20, 16)
        vl.setSpacing(6)

        v_lbl = QLabel(verdict)
        v_lbl.setFont(font(15, bold=True, mono=True))
        v_lbl.setStyleSheet(label_style(color))

        url_lbl = QLabel(result.url)
        url_lbl.setFont(font(10, mono=True))
        url_lbl.setStyleSheet(label_style(TEXT_MUTED))
        url_lbl.setWordWrap(True)

        row1 = QHBoxLayout()
        score_lbl = QLabel(f"Risk Skoru:  {result.risk_score} / 100")
        score_lbl.setFont(font(11, bold=True, mono=True))
        score_lbl.setStyleSheet(label_style(TEXT))

        conf_map = {"LOW": "Güven: Yüksek", "MEDIUM": "Güven: Orta", "HIGH": "Güven: Yüksek"}
        conf_tag = Tag(conf_map.get(result.confidence, f"Güven: {result.confidence}"), color, dim)
        phish_tag = Tag(
            "PHİSHİNG ✔" if result.is_phishing else "TEMİZ",
            DANGER if result.is_phishing else ACCENT,
            DANGER_DIM if result.is_phishing else ACCENT_DIM,
        )

        row1.addWidget(score_lbl)
        row1.addStretch()
        row1.addWidget(phish_tag)
        row1.addSpacing(6)
        row1.addWidget(conf_tag)

        vl.addWidget(v_lbl)
        vl.addWidget(url_lbl)
        vl.addSpacing(2)
        vl.addLayout(row1)
        self._layout.addWidget(vcard)

        # ── Risk faktörleri ────────────────────────
        rcard = QFrame()
        rcard.setStyleSheet(card_style())
        rl = QVBoxLayout(rcard)
        rl.setContentsMargins(20, 14, 20, 14)
        rl.setSpacing(8)

        sec = QLabel("TESPİT EDİLEN RİSK FAKTÖRLERİ")
        sec.setFont(font(9, bold=True, mono=True))
        sec.setStyleSheet(label_style(TEXT_MUTED))
        rl.addWidget(sec)
        rl.addWidget(HLine())

        for reason in result.reasons:
            row = QHBoxLayout()
            row.setSpacing(10)
            b = QLabel("▸")
            b.setFont(font(10, mono=True))
            b.setStyleSheet(label_style(color))
            b.setFixedWidth(14)
            b.setAlignment(Qt.AlignTop | Qt.AlignLeft)
            r = QLabel(reason)
            r.setFont(font(10))
            r.setStyleSheet(label_style(TEXT))
            r.setWordWrap(True)
            row.addWidget(b, 0, Qt.AlignTop)
            row.addWidget(r)
            rl.addLayout(row)

        self._layout.addWidget(rcard)

        # ── Öneri ─────────────────────────────────
        rec_card = QFrame()
        rec_card.setStyleSheet(card_style(bg=ACCENT_DIM, border=ACCENT))
        rcl = QVBoxLayout(rec_card)
        rcl.setContentsMargins(20, 12, 20, 12)
        rcl.setSpacing(4)

        rt = QLabel("ÖNERİ")
        rt.setFont(font(9, bold=True, mono=True))
        rt.setStyleSheet(label_style(ACCENT))

        rtx = QLabel(result.recommendation)
        rtx.setFont(font(10))
        rtx.setStyleSheet(label_style(TEXT))
        rtx.setWordWrap(True)

        rcl.addWidget(rt)
        rcl.addWidget(rtx)
        self._layout.addWidget(rec_card)

        # ── Blockchain ─────────────────────────────
        bc_card = QFrame()
        bc_bg   = DANGER_DIM if result.should_report else BG_CARD2
        bc_bdr  = DANGER     if result.should_report else BORDER
        bc_card.setStyleSheet(card_style(bg=bc_bg, border=bc_bdr))
        bcl = QVBoxLayout(bc_card)
        bcl.setContentsMargins(20, 14, 20, 14)
        bcl.setSpacing(8)

        top_row = QHBoxLayout()
        info_col = QVBoxLayout()
        info_col.setSpacing(2)

        bc_title = QLabel(
            "⛓  Blockchain'e Kaydet" if result.should_report else "⛓  Blockchain Kaydı Gerekmiyor"
        )
        bc_title.setFont(font(11, bold=True))
        bc_title.setStyleSheet(label_style(DANGER if result.should_report else TEXT_MUTED))

        bc_desc = QLabel(
            "Bu URL phishing olarak zincire yazılsın." if result.should_report
            else "URL yeterli tehdit skoru taşımıyor."
        )
        bc_desc.setFont(font(9, mono=True))
        bc_desc.setStyleSheet(label_style(TEXT_DIM))

        info_col.addWidget(bc_title)
        info_col.addWidget(bc_desc)

        self._bc_btn = QPushButton("  Blockchain'e Gönder  ▶")
        self._bc_btn.setFont(font(10, bold=True, mono=True))
        self._bc_btn.setFixedHeight(38)
        self._bc_btn.setEnabled(result.should_report)
        self._bc_btn.setCursor(Qt.PointingHandCursor if result.should_report else Qt.ForbiddenCursor)

        if result.should_report:
            self._bc_btn.setStyleSheet(f"""
                QPushButton {{ color:#fff; background:{DANGER}; border:none; border-radius:8px; padding:0 18px; }}
                QPushButton:hover {{ background:#cc3a3a; }}
                QPushButton:pressed {{ background:#992b2b; }}
            """)
        else:
            self._bc_btn.setStyleSheet(f"""
                QPushButton {{ color:{TEXT_DIM}; background:{BG_CARD2}; border:1px solid {BORDER}; border-radius:8px; padding:0 18px; }}
            """)

        self._bc_btn.clicked.connect(self._send_to_blockchain)

        top_row.addLayout(info_col)
        top_row.addStretch()
        top_row.addWidget(self._bc_btn)
        bcl.addLayout(top_row)

        self._tx_lbl = QLabel("")
        self._tx_lbl.setFont(font(9, mono=True))
        self._tx_lbl.setWordWrap(True)
        self._tx_lbl.setVisible(False)
        bcl.addWidget(self._tx_lbl)

        self._layout.addWidget(bc_card)
        self._layout.addStretch()

    def _send_to_blockchain(self):
        if not self._result or not self._bc:
            self._tx_lbl.setText("Blockchain servisi başlatılamadı. Ganache çalışıyor mu?")
            self._tx_lbl.setStyleSheet(label_style(DANGER))
            self._tx_lbl.setVisible(True)
            return

        self._bc_btn.setEnabled(False)
        self._bc_btn.setText("  Gönderiliyor...")
        self._tx_lbl.setVisible(False)

        reason = " | ".join(self._result.reasons)
        self._bc_wkr = BlockchainWorker(self._bc, self._result.url, reason)
        self._bc_wkr.done_signal.connect(self._bc_done)
        self._bc_wkr.err_signal.connect(self._bc_error)
        self._bc_wkr.start()

    def _bc_done(self, tx_hash):
        self._bc_btn.setText("  Gönderildi ✔")
        self._bc_btn.setStyleSheet(f"""
            QPushButton {{ color:{ACCENT}; background:{ACCENT_DIM}; border:1px solid {ACCENT}; border-radius:8px; padding:0 18px; }}
        """)
        self._tx_lbl.setText(f"TX Hash: {tx_hash}")
        self._tx_lbl.setStyleSheet(label_style(ACCENT))
        self._tx_lbl.setVisible(True)

    def _bc_error(self, msg):
        self._bc_btn.setEnabled(True)
        self._bc_btn.setText("  Tekrar Dene  ▶")
        self._tx_lbl.setText(f"Hata: {msg}")
        self._tx_lbl.setStyleSheet(label_style(DANGER))
        self._tx_lbl.setVisible(True)


# ─── Ana Pencere ─────────────────────────────────────────────────────────────

class PhishGuard(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("PhishGuard — Blockchain + LLM Phishing Tespit")
        self.resize(920, 720)
        self.setMinimumSize(700, 500)
        self.setStyleSheet(f"QMainWindow {{ background:{BG}; }} QScrollBar:vertical {{ background:{BG_CARD2}; width:6px; border-radius:3px; }} QScrollBar::handle:vertical {{ background:{BORDER}; border-radius:3px; }}")

        self._analyzer = None
        self._bc       = None
        self._worker   = None
        self.history   = []
        self.total     = 0
        self.phish_n   = 0

        self._build_ui()
        QTimer.singleShot(100, self._init_services)

    # ── UI ───────────────────────────────────────

    def _build_ui(self):
        root_w = QWidget()
        root_w.setStyleSheet(f"background:{BG};")
        self.setCentralWidget(root_w)

        root = QVBoxLayout(root_w)
        root.setContentsMargins(24, 20, 24, 16)
        root.setSpacing(12)

        # Header
        root.addLayout(self._header())
        root.addWidget(HLine())

        # Status bar
        root.addLayout(self._status_bar())

        # URL girişi
        root.addLayout(self._url_row())

        # Loading mesajı
        self.loading_lbl = QLabel("")
        self.loading_lbl.setFont(font(10, mono=True))
        self.loading_lbl.setStyleSheet(f"color:{ACCENT}; background:transparent;")
        self.loading_lbl.setAlignment(Qt.AlignCenter)
        self.loading_lbl.setVisible(False)
        root.addWidget(self.loading_lbl)

        # Sonuç paneli
        self.result_panel = ResultPanel()
        root.addWidget(self.result_panel, stretch=1)

        # Geçmiş
        root.addWidget(HLine())
        root.addLayout(self._history_bar())

    def _header(self):
        hl = QHBoxLayout()
        hl.setSpacing(10)

        ico = QLabel("🛡")
        ico.setFont(font(20))
        ico.setStyleSheet("background:transparent;")

        title = QLabel("PhishGuard")
        title.setFont(font(18, bold=True, mono=True))
        title.setStyleSheet(label_style(ACCENT))

        sub = QLabel("Blockchain Destekli LLM Phishing Tespit Sistemi")
        sub.setFont(font(9))
        sub.setStyleSheet(label_style(TEXT_MUTED))

        hl.addWidget(ico)
        hl.addWidget(title)
        hl.addSpacing(4)
        hl.addWidget(sub)
        hl.addStretch()

        self.ollama_tag = Tag("● Ollama: Başlatılıyor...", TEXT_MUTED, BG_CARD2)
        self.chain_tag  = Tag("⛓ Ganache: Kontrol...",   TEXT_MUTED, BG_CARD2)
        hl.addWidget(self.ollama_tag)
        hl.addSpacing(6)
        hl.addWidget(self.chain_tag)
        return hl

    def _status_bar(self):
        hl = QHBoxLayout()
        hl.setSpacing(8)

        def stat(title_text, attr):
            f2 = QFrame()
            f2.setStyleSheet(card_style(bg=BG_CARD2, border=BORDER, radius=8))
            fl = QHBoxLayout(f2)
            fl.setContentsMargins(14, 8, 14, 8)
            t = QLabel(title_text)
            t.setFont(font(9, mono=True))
            t.setStyleSheet(label_style(TEXT_MUTED))
            v = QLabel("—")
            v.setFont(font(11, bold=True, mono=True))
            v.setStyleSheet(label_style(TEXT))
            setattr(self, attr, v)
            fl.addWidget(t)
            fl.addStretch()
            fl.addWidget(v)
            return f2

        hl.addWidget(stat("LLM Modeli",     "lbl_model"))
        hl.addWidget(stat("Toplam Analiz",  "lbl_total"))
        hl.addWidget(stat("Phishing Tespit","lbl_phish"))
        hl.addWidget(stat("Kontrat",        "lbl_contract"))
        return hl

    def _url_row(self):
        hl = QHBoxLayout()
        hl.setSpacing(10)

        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText("https://örnek.com  —  şüpheli bir URL girin ve Enter'a basın...")
        self.url_input.setFont(font(11, mono=True))
        self.url_input.setFixedHeight(46)
        self.url_input.setStyleSheet(f"""
            QLineEdit {{
                background:{BG_PANEL}; color:{TEXT};
                border:1px solid {BORDER}; border-radius:10px; padding:0 16px;
            }}
            QLineEdit:focus {{ border:1px solid {ACCENT}; }}
        """)
        self.url_input.returnPressed.connect(self._start_analysis)

        self.scan_btn = QPushButton("  Analiz Et  ▶")
        self.scan_btn.setFont(font(11, bold=True, mono=True))
        self.scan_btn.setFixedSize(148, 46)
        self.scan_btn.setCursor(Qt.PointingHandCursor)
        self.scan_btn.setStyleSheet(f"""
            QPushButton {{ color:#000; background:{ACCENT}; border:none; border-radius:10px; }}
            QPushButton:hover {{ background:#00a87e; }}
            QPushButton:pressed {{ background:#008f6b; }}
            QPushButton:disabled {{ background:{BG_CARD2}; color:{TEXT_DIM}; }}
        """)
        self.scan_btn.clicked.connect(self._start_analysis)

        hl.addWidget(self.url_input)
        hl.addWidget(self.scan_btn)
        return hl

    def _history_bar(self):
        hl = QHBoxLayout()
        hl.setSpacing(8)

        t = QLabel("SON TARAMALAR")
        t.setFont(font(9, bold=True, mono=True))
        t.setStyleSheet(label_style(TEXT_MUTED))
        hl.addWidget(t)

        self.hist_layout = QHBoxLayout()
        self.hist_layout.setSpacing(6)
        hl.addLayout(self.hist_layout)
        hl.addStretch()

        clr = QPushButton("Temizle")
        clr.setFont(font(9, mono=True))
        clr.setFixedHeight(24)
        clr.setCursor(Qt.PointingHandCursor)
        clr.setStyleSheet(f"QPushButton{{color:{TEXT_DIM};background:transparent;border:none;}} QPushButton:hover{{color:{DANGER};}}")
        clr.clicked.connect(self._clear_history)
        hl.addWidget(clr)
        return hl

    # ── Servisler ────────────────────────────────

    def _init_services(self):
        def run():
            # Ollama / LLMAnalyzer
            try:
                self._analyzer = LLMAnalyzer()
                self.ollama_tag.setText("● Ollama: Aktif")
                self.ollama_tag._set(ACCENT, ACCENT_DIM)
                self.lbl_model.setText(self._analyzer.model)
                self.lbl_model.setStyleSheet(label_style(ACCENT))
            except Exception as e:
                self.ollama_tag.setText("○ Ollama: Çevrimdışı")
                self.ollama_tag._set(DANGER, DANGER_DIM)
                self.lbl_model.setText("Hata")
                self.lbl_model.setStyleSheet(label_style(DANGER))

            # Blockchain
            try:
                self._bc = BlockchainService()
                if self._bc.w3.is_connected():
                    self.chain_tag.setText("⛓ Ganache: Bağlı")
                    self.chain_tag._set(ACCENT, ACCENT_DIM)
                    short = self._bc.contract_address[:8] + "…" + self._bc.contract_address[-4:]
                    self.lbl_contract.setText(short)
                    self.lbl_contract.setStyleSheet(label_style(ACCENT))
                else:
                    raise Exception("bağlantı yok")
            except Exception:
                self.chain_tag.setText("⛓ Ganache: Kapalı")
                self.chain_tag._set(DANGER, DANGER_DIM)
                self.lbl_contract.setText("Kapalı")
                self.lbl_contract.setStyleSheet(label_style(DANGER))

        threading.Thread(target=run, daemon=True).start()

    # ── Analiz ───────────────────────────────────

    def _start_analysis(self):
        if not self._analyzer:
            self.loading_lbl.setText("⚠  Ollama başlatılamadı.  Terminalde 'ollama serve' çalıştırın.")
            self.loading_lbl.setVisible(True)
            return

        url = self.url_input.text().strip()
        if not url:
            self.url_input.setStyleSheet(self.url_input.styleSheet().replace(f"border:1px solid {BORDER};", f"border:1px solid {DANGER};"))
            QTimer.singleShot(1400, lambda: self.url_input.setStyleSheet(self.url_input.styleSheet().replace(f"border:1px solid {DANGER};", f"border:1px solid {BORDER};")))
            return

        self.scan_btn.setEnabled(False)
        self.result_panel.clear()
        self.loading_lbl.setVisible(True)

        self._worker = AnalysisWorker(url, self._analyzer)
        self._worker.step_signal.connect(lambda msg: self.loading_lbl.setText(f"⟳  {msg}"))
        self._worker.done_signal.connect(self._on_done)
        self._worker.err_signal.connect(self._on_error)
        self._worker.start()

    def _on_done(self, result):
        self.loading_lbl.setVisible(False)
        self.scan_btn.setEnabled(True)
        self.total  += 1
        if result.is_phishing:
            self.phish_n += 1
        self.lbl_total.setText(str(self.total))
        self.lbl_phish.setText(str(self.phish_n))
        self.lbl_phish.setStyleSheet(label_style(DANGER if self.phish_n else TEXT))
        self._push_history(result)
        self.result_panel.show_result(result, self._bc)

    def _on_error(self, msg):
        self.loading_lbl.setText(f"✗  Hata: {msg}")
        self.loading_lbl.setStyleSheet(f"color:{DANGER}; background:transparent;")
        self.scan_btn.setEnabled(True)

    # ── Geçmiş ───────────────────────────────────

    def _push_history(self, result):
        self.history.insert(0, result)
        if len(self.history) > 8:
            self.history.pop()
        self._render_history()

    def _render_history(self):
        while self.hist_layout.count():
            item = self.hist_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        for r in self.history:
            color, dim, _ = RISK_COLORS.get(r.risk_level, (ACCENT, ACCENT_DIM, ""))
            short = r.url.replace("https://", "").replace("http://", "")
            short = short[:26] + "…" if len(short) > 26 else short
            btn = QPushButton(f" {short} ")
            btn.setFont(font(9, mono=True))
            btn.setFixedHeight(24)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setStyleSheet(f"""
                QPushButton {{ color:{color}; background:{dim}; border:1px solid {color}; border-radius:4px; padding:0 6px; }}
                QPushButton:hover {{ background:{BG_CARD}; }}
            """)
            btn.clicked.connect(lambda _, res=r: self.result_panel.show_result(res, self._bc))
            self.hist_layout.addWidget(btn)

    def _clear_history(self):
        self.history = []
        self._render_history()


# ─── Başlat ─────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setStyle("Fusion")

    pal = QPalette()
    pal.setColor(QPalette.Window,        QColor(BG))
    pal.setColor(QPalette.WindowText,    QColor(TEXT))
    pal.setColor(QPalette.Base,          QColor(BG_PANEL))
    pal.setColor(QPalette.Text,          QColor(TEXT))
    pal.setColor(QPalette.Button,        QColor(BG_CARD))
    pal.setColor(QPalette.ButtonText,    QColor(TEXT))
    pal.setColor(QPalette.Highlight,     QColor(ACCENT))
    pal.setColor(QPalette.HighlightedText, QColor("#000000"))
    app.setPalette(pal)

    win = PhishGuard()
    win.show()
    sys.exit(app.exec_())