import customtkinter as ctk
import sqlite3, base64, hashlib, secrets, string, os
from tkinter import messagebox
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# --- KRİPTOGRAFİ ---
def anahtar_turet(ana_sifre):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32,
        salt=b'\x12\xab\x34\xcd', iterations=100000,
    )
    return base64.urlsafe_b64encode(kdf.derive(ana_sifre.encode()))

def sifrele(metin, anahtar):
    return Fernet(anahtar).encrypt(metin.encode()).decode()

def sifre_coz(sifreli_metin, anahtar):
    try: return Fernet(anahtar).decrypt(sifreli_metin.encode()).decode()
    except: return None

# --- VERİTABANI YÖNETİMİ ---
DB_NAME = "kasa.db"

def db_hazirla():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('''CREATE TABLE IF NOT EXISTS veriler 
                    (id INTEGER PRIMARY KEY, user_id TEXT, s TEXT, u TEXT, p TEXT)''')
    try:
        cursor.execute("ALTER TABLE veriler ADD COLUMN ext_sec INTEGER DEFAULT 0")
    except sqlite3.OperationalError:
        pass
    conn.commit()
    conn.close()

def db_sorgu(sorgu, parametreler=(), don=False):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(sorgu, parametreler)
    res = cursor.fetchall() if don else None
    conn.commit()
    conn.close()
    return res

# --- RENK PALETİ ---
COLORS = {
    "bg":           "#0f1117",
    "bg_card":      "#1a1d27",
    "bg_input":     "#12141e",
    "bg_nav":       "#13151f",
    "accent":       "#6c63ff",
    "accent_hover": "#574fd6",
    "accent_soft":  "#2a2550",
    "success":      "#22d3a5",
    "danger":       "#ff4d6d",
    "danger_soft":  "#3d1a24",
    "warning":      "#f59e0b",
    "text_main":    "#e8e9f0",
    "text_sub":     "#7a7d94",
    "text_muted":   "#4a4d62",
    "border":       "#252836",
    "border_focus": "#6c63ff",
    "copy_btn":     "#1e3a5f",
    "edit_btn":     "#1e2f4a",
    "icon_bg":      "#20223a",
}

# Site bazlı ikon renk ve simge eşleştirmesi
SITE_ICONS = {
    "google": ("🔵", "#4285F4"),
    "gmail": ("✉", "#EA4335"),
    "github": ("⚙", "#e8e9f0"),
    "twitter": ("🐦", "#1DA1F2"),
    "x": ("✕", "#e8e9f0"),
    "facebook": ("📘", "#1877F2"),
    "instagram": ("📷", "#C13584"),
    "linkedin": ("💼", "#0A66C2"),
    "netflix": ("🎬", "#E50914"),
    "spotify": ("🎵", "#1DB954"),
    "amazon": ("📦", "#FF9900"),
    "apple": ("🍎", "#e8e9f0"),
    "microsoft": ("🪟", "#0078D4"),
    "discord": ("💬", "#5865F2"),
    "reddit": ("🔴", "#FF4500"),
    "youtube": ("▶", "#FF0000"),
    "twitch": ("🎮", "#9146FF"),
    "paypal": ("💳", "#003087"),
    "bank": ("🏦", "#22d3a5"),
    "banka": ("🏦", "#22d3a5"),
}

def get_site_icon(site_name):
    if not site_name:
        return ("🔑", COLORS["accent"])
    lower = site_name.lower()
    for key, (icon, color) in SITE_ICONS.items():
        if key in lower:
            return (icon, color)
    # İlk harf ile renkli ikon
    colors_cycle = ["#6c63ff", "#22d3a5", "#f59e0b", "#ff4d6d", "#3b82f6", "#ec4899"]
    color = colors_cycle[ord(site_name[0].upper()) % len(colors_cycle)]
    return (site_name[0].upper(), color)


class KasaUygulamasi(ctk.CTk):
    def __init__(self):
        super().__init__()
        db_hazirla()
        self.title("KeyMan — Güvenli Kasa")
        self.geometry("1050x680")
        self.minsize(800, 550)
        ctk.set_appearance_mode("dark")
        self.configure(fg_color=COLORS["bg"])

        self.anahtar = None
        self.user_id = None
        self.girilen_ana_sifre = ""
        self.arama_var = ctk.StringVar()
        self.arama_var.trace("w", lambda *a: self.listele())

        self.login_ekrani()

    # ───────────────────────── LOGIN ─────────────────────────
    def login_ekrani(self):
        self.temizle()
        
        # Ana arka plan
        main = ctk.CTkFrame(self, fg_color=COLORS["bg"])
        main.pack(fill="both", expand=True)
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(0, weight=1)

        # Kart
        card = ctk.CTkFrame(
            main,
            fg_color=COLORS["bg_card"],
            corner_radius=24,
            border_width=1,
            border_color=COLORS["border"],
            width=420,
        )
        card.grid(row=0, column=0, padx=40, pady=40)
        card.grid_propagate(False)
        card.configure(width=420, height=480)

        # Logo alanı
        logo_frame = ctk.CTkFrame(card, fg_color=COLORS["accent_soft"], corner_radius=20, width=72, height=72)
        logo_frame.pack(pady=(48, 0))
        logo_frame.pack_propagate(False)
        ctk.CTkLabel(logo_frame, text="🔐", font=("Segoe UI Emoji", 30)).place(relx=0.5, rely=0.5, anchor="center")

        ctk.CTkLabel(card, text="KeyMan", font=("Georgia", 28, "bold"),
                     text_color=COLORS["text_main"]).pack(pady=(16, 2))
        ctk.CTkLabel(card, text="Şifreleriniz güvende", font=("Segoe UI", 12),
                     text_color=COLORS["text_sub"]).pack(pady=(0, 32))

        # Şifre girişi
        entry_frame = ctk.CTkFrame(card, fg_color=COLORS["bg_input"], corner_radius=12,
                                   border_width=1, border_color=COLORS["border"], width=310, height=50)
        entry_frame.pack(pady=(0, 8))
        entry_frame.pack_propagate(False)

        ctk.CTkLabel(entry_frame, text="🔑", font=("Segoe UI Emoji", 16),
                     text_color=COLORS["text_sub"]).place(x=14, rely=0.5, anchor="w")
        
        self.pass_entry = ctk.CTkEntry(
            entry_frame,
            placeholder_text="Ana şifrenizi girin",
            show="●",
            width=230,
            height=38,
            fg_color="transparent",
            border_width=0,
            font=("Segoe UI", 13),
            text_color=COLORS["text_main"],
            placeholder_text_color=COLORS["text_muted"],
        )
        self.pass_entry.place(x=44, rely=0.5, anchor="w")
        self.pass_entry.bind("<Return>", lambda e: self.giris_yap())

        ctk.CTkButton(
            card,
            text="Kasayı Aç  →",
            command=self.giris_yap,
            width=310, height=48,
            corner_radius=12,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            font=("Segoe UI", 14, "bold"),
            text_color="white",
        ).pack(pady=20)

        ctk.CTkLabel(card, text="Şifreniz yalnızca sizin cihazınızda saklanır.",
                     font=("Segoe UI", 10), text_color=COLORS["text_muted"]).pack()

    def giris_yap(self):
        sifre = self.pass_entry.get()
        if not sifre: return
        self.girilen_ana_sifre = sifre
        self.user_id = hashlib.sha256(sifre.encode()).hexdigest()
        self.anahtar = anahtar_turet(sifre)
        self.ana_menu()

    # ───────────────────────── ANA MENÜ ─────────────────────────
    def ana_menu(self):
        self.temizle()

        # NAV BAR
        nav = ctk.CTkFrame(self, fg_color=COLORS["bg_nav"], height=64, corner_radius=0,
                           border_width=0)
        nav.pack(side="top", fill="x")
        nav.pack_propagate(False)

        # Sol: Logo
        logo_nav = ctk.CTkFrame(nav, fg_color=COLORS["accent_soft"], corner_radius=10, width=36, height=36)
        logo_nav.place(x=22, rely=0.5, anchor="w")
        logo_nav.pack_propagate(False)
        ctk.CTkLabel(logo_nav, text="🔐", font=("Segoe UI Emoji", 16)).place(relx=0.5, rely=0.5, anchor="center")
        ctk.CTkLabel(nav, text="KeyMan", font=("Georgia", 17, "bold"),
                     text_color=COLORS["text_main"]).place(x=66, rely=0.5, anchor="w")

        # Sağ: Butonlar
        btn_frame = ctk.CTkFrame(nav, fg_color="transparent")
        btn_frame.place(relx=1.0, x=-16, rely=0.5, anchor="e")

        ctk.CTkButton(
            btn_frame, text="+ Yeni Şifre", width=130, height=36,
            corner_radius=10,
            fg_color=COLORS["accent"], hover_color=COLORS["accent_hover"],
            font=("Segoe UI", 13, "bold"), text_color="white",
            command=lambda: self.kayit_penceresi()
        ).pack(side="right", padx=(8, 0))

        ctk.CTkButton(
            btn_frame, text="Çıkış", width=80, height=36,
            corner_radius=10,
            fg_color=COLORS["danger_soft"], hover_color="#5c1525",
            font=("Segoe UI", 12), text_color=COLORS["danger"],
            command=self.login_ekrani
        ).pack(side="right")

        # İÇERİK ALANI
        content = ctk.CTkFrame(self, fg_color=COLORS["bg"])
        content.pack(fill="both", expand=True, padx=24, pady=16)

        # Başlık + arama
        top_row = ctk.CTkFrame(content, fg_color="transparent")
        top_row.pack(fill="x", pady=(0, 14))

        ctk.CTkLabel(top_row, text="Şifrelerim", font=("Georgia", 20, "bold"),
                     text_color=COLORS["text_main"]).pack(side="left")

        # Arama kutusu
        search_frame = ctk.CTkFrame(top_row, fg_color=COLORS["bg_card"], corner_radius=10,
                                    border_width=1, border_color=COLORS["border"], width=240, height=38)
        search_frame.pack(side="right")
        search_frame.pack_propagate(False)
        ctk.CTkLabel(search_frame, text="🔍", font=("Segoe UI Emoji", 13),
                     text_color=COLORS["text_sub"]).place(x=10, rely=0.5, anchor="w")
        ctk.CTkEntry(
            search_frame,
            placeholder_text="Ara...",
            textvariable=self.arama_var,
            width=185, height=32,
            fg_color="transparent", border_width=0,
            font=("Segoe UI", 12), text_color=COLORS["text_main"],
            placeholder_text_color=COLORS["text_muted"],
        ).place(x=34, rely=0.5, anchor="w")

        # Kart listesi
        self.scroll_frame = ctk.CTkScrollableFrame(
            content,
            fg_color="transparent",
            scrollbar_button_color=COLORS["border"],
            scrollbar_button_hover_color=COLORS["accent"],
        )
        self.scroll_frame.pack(fill="both", expand=True)
        self.listele()

    # ───────────────────────── LİSTELE ─────────────────────────
    def listele(self):
        for widget in self.scroll_frame.winfo_children():
            widget.destroy()

        veriler = db_sorgu(
            "SELECT id, s, u, p, ext_sec FROM veriler WHERE user_id = ?",
            (self.user_id,), True
        )

        arama = self.arama_var.get().lower() if hasattr(self, "arama_var") else ""

        if not veriler:
            self._bos_durum()
            return

        shown = 0
        for row in veriler:
            s = sifre_coz(row[1], self.anahtar) or ""
            u = sifre_coz(row[2], self.anahtar) or ""
            p = sifre_coz(row[3], self.anahtar) or ""
            ext_sec = row[4]

            if arama and arama not in s.lower() and arama not in u.lower():
                continue

            self._kayit_karti(row, s, u, p, ext_sec)
            shown += 1

        if shown == 0:
            ctk.CTkLabel(self.scroll_frame, text=f'"{arama}" için sonuç bulunamadı.',
                         font=("Segoe UI", 13), text_color=COLORS["text_muted"]).pack(pady=40)

    def _bos_durum(self):
        frame = ctk.CTkFrame(self.scroll_frame, fg_color="transparent")
        frame.pack(expand=True, pady=60)
        ctk.CTkLabel(frame, text="🔒", font=("Segoe UI Emoji", 48)).pack()
        ctk.CTkLabel(frame, text="Henüz şifre eklenmedi",
                     font=("Georgia", 16), text_color=COLORS["text_sub"]).pack(pady=8)
        ctk.CTkLabel(frame, text='Yukarıdaki "+ Yeni Şifre" butonuna tıklayın.',
                     font=("Segoe UI", 12), text_color=COLORS["text_muted"]).pack()

    def _kayit_karti(self, row, s, u, p, ext_sec):
        # Kart çerçevesi
        card = ctk.CTkFrame(
            self.scroll_frame,
            fg_color=COLORS["bg_card"],
            corner_radius=14,
            border_width=1,
            border_color=COLORS["border"],
            height=72,
        )
        card.pack(fill="x", pady=5, padx=2)
        card.pack_propagate(False)

        # --- Sol: İkon + İsim ---
        left = ctk.CTkFrame(card, fg_color="transparent")
        left.place(x=14, rely=0.5, anchor="w")

        icon_char, icon_color = get_site_icon(s)
        icon_frame = ctk.CTkFrame(left, fg_color=COLORS["icon_bg"], corner_radius=10,
                                  width=44, height=44)
        icon_frame.pack(side="left")
        icon_frame.pack_propagate(False)
        ctk.CTkLabel(icon_frame, text=icon_char, font=("Segoe UI Emoji", 18),
                     text_color=icon_color).place(relx=0.5, rely=0.5, anchor="center")

        info = ctk.CTkFrame(left, fg_color="transparent")
        info.pack(side="left", padx=(12, 0))

        site_row = ctk.CTkFrame(info, fg_color="transparent")
        site_row.pack(anchor="w")
        ctk.CTkLabel(site_row, text=s if s else "—", font=("Segoe UI", 13, "bold"),
                     text_color=COLORS["text_main"]).pack(side="left")
        if ext_sec == 1:
            ctk.CTkLabel(site_row, text=" 🔒", font=("Segoe UI Emoji", 10),
                         text_color=COLORS["warning"]).pack(side="left", padx=(4, 0))

        ctk.CTkLabel(info, text=u if u else "kullanıcı adı yok",
                     font=("Segoe UI", 11), text_color=COLORS["text_sub"]).pack(anchor="w")

        # --- Orta: Şifre göstergesi ---
        mid = ctk.CTkFrame(card, fg_color="transparent")
        mid.place(relx=0.52, rely=0.5, anchor="center")

        pass_label = ctk.CTkLabel(
            mid, text="●  ●  ●  ●  ●  ●  ●  ●",
            font=("Courier New", 13), text_color=COLORS["text_muted"], width=170
        )
        pass_label.pack()

        # --- Sağ: Butonlar ---
        btn_frame = ctk.CTkFrame(card, fg_color="transparent")
        btn_frame.place(relx=1.0, x=-14, rely=0.5, anchor="e")

        # Göster butonu
        ctk.CTkButton(
            btn_frame, text="👁", width=38, height=34,
            corner_radius=9, fg_color=COLORS["icon_bg"],
            hover_color=COLORS["accent_soft"], font=("Segoe UI Emoji", 15),
            text_color=COLORS["text_sub"],
            command=lambda l=pass_label, pw=p, es=ext_sec: self.sifre_goster_kontrol(l, pw, es)
        ).pack(side="left", padx=3)

        # Kopyala
        ctk.CTkButton(
            btn_frame, text="📋", width=38, height=34,
            corner_radius=9, fg_color=COLORS["copy_btn"],
            hover_color="#1a4a80", font=("Segoe UI Emoji", 15),
            text_color="#60a5fa",
            command=lambda pw=p: self.kopyala(pw)
        ).pack(side="left", padx=3)

        # Düzenle
        ctk.CTkButton(
            btn_frame, text="✏", width=38, height=34,
            corner_radius=9, fg_color=COLORS["edit_btn"],
            hover_color="#1a3060", font=("Segoe UI Emoji", 15),
            text_color="#93c5fd",
            command=lambda r=row: self.kayit_penceresi(r)
        ).pack(side="left", padx=3)

        # Sil
        ctk.CTkButton(
            btn_frame, text="🗑", width=38, height=34,
            corner_radius=9, fg_color=COLORS["danger_soft"],
            hover_color="#5c1525", font=("Segoe UI Emoji", 15),
            text_color=COLORS["danger"],
            command=lambda r=row[0]: self.sil(r)
        ).pack(side="left", padx=3)

    # ───────────────────────── ŞİFRE GÖSTER ─────────────────────────
    def sifre_goster_kontrol(self, label, gercek_sifre, ext_sec):
        if label.cget("text") != "●  ●  ●  ●  ●  ●  ●  ●":
            label.configure(text="●  ●  ●  ●  ●  ●  ●  ●", text_color=COLORS["text_muted"],
                            font=("Courier New", 13))
            return
        if ext_sec == 1:
            dialog = ctk.CTkInputDialog(
                text="🔒  Hassas şifre!\n\nAna Şifrenizi girin:", title="Güvenlik Doğrulama"
            )
            if dialog.get_input() == self.girilen_ana_sifre:
                self.sifre_ac(label, gercek_sifre)
            else:
                messagebox.showerror("Hata", "Yanlış ana şifre!")
        else:
            self.sifre_ac(label, gercek_sifre)

    def sifre_ac(self, label, sifre):
        label.configure(text=sifre, text_color=COLORS["success"],
                        font=("Courier New", 13, "bold"))
        self.after(10000, lambda: label.configure(
            text="●  ●  ●  ●  ●  ●  ●  ●",
            text_color=COLORS["text_muted"],
            font=("Courier New", 13)
        ))

    # ───────────────────────── KAYIT PENCERESİ ─────────────────────────
    def kayit_penceresi(self, row=None):
        if row and row[4] == 1:
            dialog = ctk.CTkInputDialog(
                text="🔒  Hassas kaydı DÜZENLEMEK için\n\nAna Şifrenizi girin:", title="Güvenlik Kontrolü"
            )
            if dialog.get_input() != self.girilen_ana_sifre:
                messagebox.showerror("Erişim Engellendi", "Şifre doğrulanamadı!")
                return

        win = ctk.CTkToplevel(self)
        win.title("Kayıt Düzenle" if row else "Yeni Şifre Ekle")
        win.geometry("440x540")
        win.configure(fg_color=COLORS["bg"])
        win.attributes("-topmost", True)
        win.resizable(False, False)

        s_val = sifre_coz(row[1], self.anahtar) if row else ""
        u_val = sifre_coz(row[2], self.anahtar) if row else ""
        p_val = sifre_coz(row[3], self.anahtar) if row else ""
        sec_val = row[4] if row else 0

        # Başlık
        header = ctk.CTkFrame(win, fg_color=COLORS["bg_nav"], corner_radius=0, height=56)
        header.pack(fill="x")
        header.pack_propagate(False)
        title_text = "✏  Kaydı Düzenle" if row else "＋  Yeni Şifre"
        ctk.CTkLabel(header, text=title_text, font=("Georgia", 15, "bold"),
                     text_color=COLORS["text_main"]).place(x=20, rely=0.5, anchor="w")

        body = ctk.CTkFrame(win, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=28, pady=20)

        def alan(parent, label, placeholder, show=None, val=""):
            ctk.CTkLabel(parent, text=label, font=("Segoe UI", 11, "bold"),
                         text_color=COLORS["text_sub"], anchor="w").pack(fill="x", pady=(12, 3))
            entry = ctk.CTkEntry(
                parent, placeholder_text=placeholder,
                width=380, height=44, corner_radius=10,
                fg_color=COLORS["bg_input"], border_width=1, border_color=COLORS["border"],
                font=("Segoe UI", 13), text_color=COLORS["text_main"],
                placeholder_text_color=COLORS["text_muted"],
                **({"show": "●"} if show else {})
            )
            entry.pack()
            if val:
                entry.insert(0, val)
            return entry

        s_entry = alan(body, "SİTE ADI", "örn: Google, GitHub...", val=s_val)
        u_entry = alan(body, "KULLANICI ADI / E-POSTA", "örn: kullanici@mail.com", val=u_val)

        # Şifre satırı (göster/gizle + üret)
        ctk.CTkLabel(body, text="ŞİFRE", font=("Segoe UI", 11, "bold"),
                     text_color=COLORS["text_sub"], anchor="w").pack(fill="x", pady=(12, 3))
        p_row = ctk.CTkFrame(body, fg_color="transparent")
        p_row.pack(fill="x")

        p_entry = ctk.CTkEntry(
            p_row, placeholder_text="Şifre", show="●",
            height=44, corner_radius=10,
            fg_color=COLORS["bg_input"], border_width=1, border_color=COLORS["border"],
            font=("Courier New", 13), text_color=COLORS["success"],
            placeholder_text_color=COLORS["text_muted"],
        )
        p_entry.pack(side="left", fill="x", expand=True)
        if p_val:
            p_entry.insert(0, p_val)

        def toggle_show():
            cur = p_entry.cget("show")
            p_entry.configure(show="" if cur else "●")
            show_btn.configure(text="🙈" if not cur else "👁")

        show_btn = ctk.CTkButton(
            p_row, text="👁", width=44, height=44, corner_radius=10,
            fg_color=COLORS["icon_bg"], hover_color=COLORS["accent_soft"],
            font=("Segoe UI Emoji", 16), text_color=COLORS["text_sub"],
            command=toggle_show
        )
        show_btn.pack(side="left", padx=(6, 0))

        def sifre_uret():
            new_p = ''.join(secrets.choice(string.ascii_letters + string.digits + "!@#$%") for _ in range(18))
            p_entry.delete(0, "end")
            p_entry.insert(0, new_p)
            p_entry.configure(show="")
            show_btn.configure(text="🙈")

        ctk.CTkButton(
            body, text="⚡  Güçlü Şifre Üret", height=36, corner_radius=10,
            fg_color=COLORS["accent_soft"], hover_color=COLORS["accent"],
            font=("Segoe UI", 12), text_color=COLORS["accent"],
            command=sifre_uret
        ).pack(fill="x", pady=(10, 0))

        # Hassas kayıt
        sec_var = ctk.IntVar(value=sec_val)
        sec_frame = ctk.CTkFrame(body, fg_color=COLORS["bg_card"], corner_radius=10,
                                 border_width=1, border_color=COLORS["border"])
        sec_frame.pack(fill="x", pady=14)
        ctk.CTkCheckBox(
            sec_frame, text="Hassas kayıt — gösterirken/düzenlerken şifre sor",
            variable=sec_var,
            font=("Segoe UI", 12), text_color=COLORS["warning"],
            fg_color=COLORS["accent"], hover_color=COLORS["accent_hover"],
            checkmark_color="white",
        ).pack(padx=14, pady=12, anchor="w")

        def kaydet():
            site, user, pw = s_entry.get(), u_entry.get(), p_entry.get()
            if not pw:
                pw = ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(16))
            s_enc = sifrele(site, self.anahtar)
            u_enc = sifrele(user, self.anahtar)
            p_enc = sifrele(pw, self.anahtar)
            ext_sec = sec_var.get()
            if row:
                db_sorgu("UPDATE veriler SET s=?, u=?, p=?, ext_sec=? WHERE id=?",
                         (s_enc, u_enc, p_enc, ext_sec, row[0]))
            else:
                db_sorgu("INSERT INTO veriler (user_id, s, u, p, ext_sec) VALUES (?, ?, ?, ?, ?)",
                         (self.user_id, s_enc, u_enc, p_enc, ext_sec))
            win.destroy()
            self.listele()

        ctk.CTkButton(
            body, text="💾  Kaydet", height=46, corner_radius=12,
            fg_color=COLORS["accent"], hover_color=COLORS["accent_hover"],
            font=("Segoe UI", 14, "bold"), text_color="white",
            command=kaydet
        ).pack(fill="x", pady=(4, 0))

    # ───────────────────────── YARDIMCI ─────────────────────────
    def kopyala(self, metin):
        self.clipboard_clear()
        self.clipboard_append(metin)

    def sil(self, r_id):
        if messagebox.askyesno("Onayla", "Bu kaydı silmek istediğinize emin misiniz?"):
            db_sorgu("DELETE FROM veriler WHERE id = ?", (r_id,))
            self.listele()

    def temizle(self):
        for widget in self.winfo_children():
            widget.destroy()


if __name__ == "__main__":
    app = KasaUygulamasi()
    app.mainloop()