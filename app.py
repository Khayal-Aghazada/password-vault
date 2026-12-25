"""Password Vault - a local, encrypted password manager (CustomTkinter GUI).

Run:  py app.py
"""

from __future__ import annotations

import hashlib
import time
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import messagebox

import customtkinter as ctk

from generator import (
    estimate_strength,
    generate_passphrase,
    generate_password,
    passphrase_entropy_bits,
    password_entropy_bits,
)
from vault import Entry, Vault, VaultFormatError, WrongPassword

APP_DIR = Path(__file__).resolve().parent
VAULT_PATH = str(APP_DIR / "vault.enc")

AUTO_LOCK_MS = 5 * 60 * 1000      # lock after 5 minutes of inactivity
CLIPBOARD_CLEAR_MS = 20 * 1000    # clear copied secrets after 20 seconds
MIN_MASTER_LEN = 8
MASK = "•"

# ---------------------------------------------------------------- palette
# Each colour is (light mode, dark mode).
BG = ("#F1F3F8", "#0E1016")
SIDEBAR = ("#FFFFFF", "#151821")
CARD = ("#FFFFFF", "#1A1E29")
FIELD = ("#F5F6FA", "#11141B")
BORDER = ("#E2E5EE", "#2A2F3D")
TEXT = ("#111827", "#E8EAF0")
MUTED = ("#6B7280", "#8A91A5")
ACCENT = ("#5B5BF0", "#6D6AF8")
ACCENT_HOVER = ("#4A48D9", "#5A57E6")
SECONDARY = ("#ECEEF4", "#242936")
SECONDARY_HOVER = ("#DFE2EB", "#2E3444")
ROW_HOVER = ("#F3F4F8", "#1D2230")
ROW_SELECTED = ("#ECECFE", "#262A48")
DANGER = ("#DC2626", "#F05252")
DANGER_HOVER = ("#FDECEC", "#3A1F25")
WARN_BG = ("#FFF6E5", "#2E2716")
WARN_TEXT = ("#92600A", "#E8B54A")
SUCCESS = ("#16A34A", "#34D399")

STRENGTH = {
    0: ("", "#9CA3AF"),
    1: ("Weak", "#EF4444"),
    2: ("Fair", "#F59E0B"),
    3: ("Good", "#3B82F6"),
    4: ("Strong", "#10B981"),
}
AVATAR_COLORS = ["#6366F1", "#EC4899", "#F59E0B", "#10B981", "#3B82F6",
                 "#8B5CF6", "#EF4444", "#14B8A6", "#F97316", "#06B6D4"]

FONT_FAMILY = "Segoe UI"
MONO_FAMILY = "Consolas"


def font(size=13, weight="normal", family=FONT_FAMILY):
    return ctk.CTkFont(family=family, size=size, weight=weight)


def avatar_color(name: str) -> str:
    h = int(hashlib.md5(name.lower().encode()).hexdigest(), 16)
    return AVATAR_COLORS[h % len(AVATAR_COLORS)]


# ---------------------------------------------------------------- widget helpers

def primary_button(master, text, command=None, **kw):
    kw.setdefault("height", 38)
    return ctk.CTkButton(master, text=text, command=command, fg_color=ACCENT, hover_color=ACCENT_HOVER,
                         text_color="#FFFFFF", corner_radius=10, font=font(13, "bold"), **kw)


def secondary_button(master, text, command=None, **kw):
    kw.setdefault("height", 38)
    return ctk.CTkButton(master, text=text, command=command, fg_color=SECONDARY, hover_color=SECONDARY_HOVER,
                         text_color=TEXT, corner_radius=10, font=font(13), **kw)


def danger_button(master, text, command=None, **kw):
    kw.setdefault("height", 38)
    return ctk.CTkButton(master, text=text, command=command, fg_color="transparent", hover_color=DANGER_HOVER,
                         text_color=DANGER, border_color=DANGER, border_width=1, corner_radius=10,
                         font=font(13), text_color_disabled=MUTED, **kw)


def text_field(master, placeholder="", show="", mono=False, **kw):
    kw.setdefault("height", 40)
    return ctk.CTkEntry(master, placeholder_text=placeholder, show=show, fg_color=FIELD, border_color=BORDER,
                        border_width=1, corner_radius=10, text_color=TEXT, placeholder_text_color=MUTED,
                        font=font(14, family=MONO_FAMILY) if mono else font(13), **kw)


def field_label(master, text):
    return ctk.CTkLabel(master, text=text.upper(), font=font(11, "bold"), text_color=MUTED, anchor="w")


class StrengthMeter(ctk.CTkFrame):
    """A thin coloured bar plus a label (Weak / Fair / Good / Strong)."""

    def __init__(self, master, **kw):
        super().__init__(master, fg_color="transparent", **kw)
        self.bar = ctk.CTkProgressBar(self, height=6, corner_radius=3, fg_color=BORDER, progress_color=BORDER)
        self.bar.pack(side="left", fill="x", expand=True, pady=(2, 0))
        self.bar.set(0)
        self.label = ctk.CTkLabel(self, text="", width=60, font=font(12, "bold"), anchor="e")
        self.label.pack(side="left", padx=(10, 0))

    def update_for(self, password: str) -> None:
        score, _ = estimate_strength(password) if password else (0, "")
        label, color = STRENGTH[score]
        self.bar.configure(progress_color=color if score else BORDER)  # no stray dot when empty
        self.bar.set(score / 4)
        self.label.configure(text=label, text_color=color)

    def set_bits(self, bits: float) -> None:
        score = 1 if bits < 50 else 2 if bits < 65 else 3 if bits < 80 else 4
        label, color = STRENGTH[score]
        self.bar.configure(progress_color=color)
        self.bar.set(min(bits / 128, 1.0))
        self.label.configure(text=label, text_color=color)


# ---------------------------------------------------------------- app

class App(ctk.CTk):
    def __init__(self) -> None:
        ctk.set_appearance_mode("dark")
        super().__init__(fg_color=BG)
        self.title("Password Vault")
        self.geometry("1080x760")
        self.minsize(900, 700)

        self.vault: Vault | None = None
        self.current_id: str | None = None
        self.failed_attempts = 0
        self._lock_job: str | None = None
        self._clip_job: str | None = None
        self._clip_value: str | None = None
        self._toast_job: str | None = None
        self._dialogs: list[ctk.CTkToplevel] = []
        self._rows: dict[str, ctk.CTkFrame] = {}

        self.container = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0)
        self.container.pack(fill="both", expand=True)

        for seq in ("<Any-KeyPress>", "<Any-Button>", "<Motion>", "<MouseWheel>"):
            self.bind_all(seq, self._on_activity, add="+")
        self.bind("<Control-n>", lambda _: self.vault and self.new_entry())
        self.bind("<Control-s>", lambda _: self.vault and self.save_entry())
        self.bind("<Control-f>", lambda _: self.vault and self.search.focus_set())
        self.bind("<Control-l>", lambda _: self.vault and self.lock())
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        if Vault.exists(VAULT_PATH):
            self.show_unlock()
        else:
            self.show_setup()

    # ------------------------------------------------------------ helpers

    def _clear(self) -> None:
        for w in self.container.winfo_children():
            w.destroy()
        self._rows.clear()

    def _auth_card(self, title: str, subtitle: str) -> ctk.CTkFrame:
        """Centered card used by the setup and unlock screens."""
        self._clear()
        card = ctk.CTkFrame(self.container, fg_color=CARD, corner_radius=20, border_width=1, border_color=BORDER)
        card.place(relx=0.5, rely=0.5, anchor="center")
        inner = ctk.CTkFrame(card, fg_color="transparent", width=360)
        inner.pack(padx=40, pady=36)

        logo = ctk.CTkLabel(inner, text="✱", width=64, height=64, corner_radius=18,
                            fg_color=ACCENT, text_color="#FFFFFF", font=font(28, "bold"))
        logo.pack(pady=(0, 18))
        ctk.CTkLabel(inner, text=title, font=font(22, "bold"), text_color=TEXT).pack()
        ctk.CTkLabel(inner, text=subtitle, font=font(13), text_color=MUTED, justify="center",
                     wraplength=340).pack(pady=(6, 22))
        return inner

    def _theme_button(self, master) -> ctk.CTkButton:
        def toggle():
            ctk.set_appearance_mode("light" if ctk.get_appearance_mode() == "Dark" else "dark")
            btn.configure(text=self._theme_icon())
        btn = secondary_button(master, self._theme_icon(), toggle, width=40)
        return btn

    @staticmethod
    def _theme_icon() -> str:
        return "☀" if ctk.get_appearance_mode() == "Dark" else "☾"

    # ------------------------------------------------------------ setup

    def show_setup(self) -> None:
        self.title("Password Vault - Setup")
        inner = self._auth_card("Create your vault",
                                "Choose one strong master password. It encrypts everything you store here.")

        field_label(inner, "Master password").pack(fill="x")
        pw1 = text_field(inner, "Master password", show=MASK, width=340)
        pw1.pack(fill="x", pady=(4, 0))
        meter = StrengthMeter(inner)
        meter.pack(fill="x", pady=(8, 12))
        field_label(inner, "Confirm").pack(fill="x")
        pw2 = text_field(inner, "Type it again", show=MASK, width=340)
        pw2.pack(fill="x", pady=(4, 0))

        warn = ctk.CTkLabel(inner, text="⚠  If you forget this password, your data can't be recovered. "
                                        "There is no reset.",
                            fg_color=WARN_BG, text_color=WARN_TEXT, corner_radius=10, font=font(12),
                            wraplength=310, justify="left", anchor="w")
        warn.pack(fill="x", pady=(16, 0), ipadx=10, ipady=8)

        error = ctk.CTkLabel(inner, text="", text_color=DANGER, font=font(12))
        error.pack(pady=(10, 0))

        def create(*_):
            p1, p2 = pw1.get(), pw2.get()
            if len(p1) < MIN_MASTER_LEN:
                error.configure(text=f"Use at least {MIN_MASTER_LEN} characters (12+ recommended).")
                return
            if p1 != p2:
                error.configure(text="The passwords don't match.")
                return
            if estimate_strength(p1)[0] <= 1 and not messagebox.askyesno(
                "Weak password", "This master password looks weak. Use it anyway?", parent=self
            ):
                return
            btn.configure(text="Creating…", state="disabled")
            self.update_idletasks()
            try:
                self.vault = Vault.create(VAULT_PATH, p1)
            except OSError as e:
                btn.configure(text="Create vault", state="normal")
                error.configure(text=str(e))
                return
            self.show_main()

        btn = primary_button(inner, "Create vault", create, height=42)
        btn.pack(fill="x", pady=(6, 0))

        pw1.bind("<KeyRelease>", lambda _: meter.update_for(pw1.get()))
        pw1.bind("<Return>", lambda _: pw2.focus_set())
        pw2.bind("<Return>", create)
        self.after(100, pw1.focus_set)

    # ------------------------------------------------------------ unlock

    def show_unlock(self) -> None:
        self.title("Password Vault - Locked")
        inner = self._auth_card("Welcome back", "Enter your master password to unlock your vault.")

        field_label(inner, "Master password").pack(fill="x")
        pw = text_field(inner, "Master password", show=MASK, width=340)
        pw.pack(fill="x", pady=(4, 0))
        error = ctk.CTkLabel(inner, text="", text_color=DANGER, font=font(12))
        error.pack(pady=(8, 2))
        btn = primary_button(inner, "Unlock", height=42)
        btn.pack(fill="x")
        ctk.CTkLabel(inner, text=f"Auto-locks after {AUTO_LOCK_MS // 60000} minutes of inactivity",
                     text_color=MUTED, font=font(11)).pack(pady=(16, 0))

        def unlock(*_):
            if btn.cget("state") == "disabled":
                return
            password = pw.get()
            if not password:
                return
            btn.configure(text="Unlocking…", state="disabled")
            error.configure(text="")
            self.update_idletasks()
            try:
                self.vault = Vault.open(VAULT_PATH, password)
            except WrongPassword:
                self.failed_attempts += 1
                pw.delete(0, "end")
                btn.configure(text="Unlock")
                delay = min(2 ** (self.failed_attempts - 1), 30) if self.failed_attempts >= 3 else 0
                if delay:
                    pw.configure(state="disabled")
                    self._countdown(error, btn, pw, delay)
                else:
                    btn.configure(state="normal")
                    error.configure(text="Wrong master password.")
                return
            except (VaultFormatError, OSError) as e:
                btn.configure(text="Unlock", state="normal")
                messagebox.showerror("Can't open vault", str(e), parent=self)
                return
            self.failed_attempts = 0
            self.show_main()

        btn.configure(command=unlock)
        pw.bind("<Return>", unlock)
        self.after(100, pw.focus_set)

    def _countdown(self, error, btn, entry, seconds: int) -> None:
        if not error.winfo_exists():
            return
        if seconds <= 0:
            btn.configure(state="normal")
            entry.configure(state="normal")
            error.configure(text="Wrong master password.")
            entry.focus_set()
            return
        error.configure(text=f"Wrong master password. Try again in {seconds}s.")
        self.after(1000, self._countdown, error, btn, entry, seconds - 1)

    # ------------------------------------------------------------ main view

    def show_main(self) -> None:
        self._clear()
        self.title("Password Vault")
        self.current_id = None
        self.container.grid_columnconfigure(0, weight=0)
        self.container.grid_columnconfigure(1, weight=1)
        self.container.grid_rowconfigure(0, weight=1)

        self._build_sidebar()
        self._build_detail()

        self.refresh_list()
        self.new_entry()
        self._schedule_lock()

    def _build_sidebar(self) -> None:
        side = ctk.CTkFrame(self.container, fg_color=SIDEBAR, corner_radius=0, width=310)
        side.grid(row=0, column=0, sticky="nsw")
        side.grid_propagate(False)
        side.pack_propagate(False)

        brand = ctk.CTkFrame(side, fg_color="transparent")
        brand.pack(fill="x", padx=20, pady=(22, 18))
        ctk.CTkLabel(brand, text="✱", width=34, height=34, corner_radius=10, fg_color=ACCENT,
                     text_color="#FFFFFF", font=font(16, "bold")).pack(side="left")
        ctk.CTkLabel(brand, text="Vault", font=font(20, "bold"), text_color=TEXT).pack(side="left", padx=(10, 0))

        self.search = text_field(side, "⌕  Search passwords", height=38)
        self.search.pack(fill="x", padx=16)
        self.search.bind("<KeyRelease>", lambda _: self.refresh_list(select_id=self.current_id))

        primary_button(side, "+  New password", self.new_entry).pack(fill="x", padx=16, pady=(10, 14))

        self.count_label = ctk.CTkLabel(side, text="", font=font(11, "bold"), text_color=MUTED, anchor="w")
        self.count_label.pack(fill="x", padx=22, pady=(0, 4))

        self.list_frame = ctk.CTkScrollableFrame(side, fg_color="transparent", corner_radius=0,
                                                 scrollbar_button_color=SECONDARY,
                                                 scrollbar_button_hover_color=SECONDARY_HOVER)
        self.list_frame.pack(fill="both", expand=True, padx=(8, 4), pady=(0, 8))

        foot = ctk.CTkFrame(side, fg_color="transparent")
        foot.pack(fill="x", padx=16, pady=(0, 16))
        self._theme_button(foot).pack(side="left")
        secondary_button(foot, "Master password", self.change_master_dialog, width=130).pack(side="left", padx=8)
        secondary_button(foot, "Lock", self.lock, width=70).pack(side="right")

    def _build_detail(self) -> None:
        main = ctk.CTkFrame(self.container, fg_color="transparent")
        main.grid(row=0, column=1, sticky="nsew", padx=28, pady=22)

        # header
        head = ctk.CTkFrame(main, fg_color="transparent")
        head.pack(fill="x", pady=(0, 16))
        self.head_avatar = ctk.CTkLabel(head, text="+", width=52, height=52, corner_radius=14,
                                        fg_color=SECONDARY, text_color="#FFFFFF", font=font(22, "bold"))
        self.head_avatar.pack(side="left")
        titles = ctk.CTkFrame(head, fg_color="transparent")
        titles.pack(side="left", padx=14)
        self.head_title = ctk.CTkLabel(titles, text="", font=font(22, "bold"), text_color=TEXT, anchor="w")
        self.head_title.pack(anchor="w")
        self.head_sub = ctk.CTkLabel(titles, text="", font=font(12), text_color=MUTED, anchor="w")
        self.head_sub.pack(anchor="w")
        secondary_button(head, "✦  Generator", lambda: self.generator_dialog(), width=120).pack(side="right")

        # card
        card = ctk.CTkFrame(main, fg_color=CARD, corner_radius=16, border_width=1, border_color=BORDER)
        card.pack(fill="both", expand=True)
        form = ctk.CTkFrame(card, fg_color="transparent")
        form.pack(fill="both", expand=True, padx=26, pady=24)
        form.grid_columnconfigure(0, weight=1)

        # Name
        field_label(form, "Name").grid(row=0, column=0, sticky="w")
        self.f_name = text_field(form, "e.g. Gmail, Netflix, Bank")
        self.f_name.grid(row=1, column=0, sticky="ew", pady=(4, 16))

        # Username
        field_label(form, "Username / email").grid(row=2, column=0, sticky="w")
        urow = ctk.CTkFrame(form, fg_color="transparent")
        urow.grid(row=3, column=0, sticky="ew", pady=(4, 16))
        self.f_user = text_field(urow, "you@example.com")
        self.f_user.pack(side="left", fill="x", expand=True)
        self.copy_user_btn = secondary_button(urow, "Copy", width=70, height=40)
        self.copy_user_btn.configure(command=lambda: self.copy(self.f_user.get(), "Username", self.copy_user_btn))
        self.copy_user_btn.pack(side="left", padx=(8, 0))

        # Password
        field_label(form, "Password").grid(row=4, column=0, sticky="w")
        prow = ctk.CTkFrame(form, fg_color="transparent")
        prow.grid(row=5, column=0, sticky="ew", pady=(4, 0))
        self.f_pass = text_field(prow, "Password", show=MASK, mono=True)
        self.f_pass.pack(side="left", fill="x", expand=True)
        self.f_pass.bind("<KeyRelease>", lambda _: self.meter.update_for(self.f_pass.get()))
        self.show_btn = secondary_button(prow, "Show", self._toggle_show, width=64, height=40)
        self.show_btn.pack(side="left", padx=(8, 0))
        self.copy_pass_btn = secondary_button(prow, "Copy", width=70, height=40)
        self.copy_pass_btn.configure(command=lambda: self.copy(self.f_pass.get(), "Password", self.copy_pass_btn))
        self.copy_pass_btn.pack(side="left", padx=(8, 0))
        primary_button(prow, "↻  Generate", lambda: self.generator_dialog(self._set_password),
                       width=110, height=40).pack(side="left", padx=(8, 0))
        self.meter = StrengthMeter(form)
        self.meter.grid(row=6, column=0, sticky="ew", pady=(8, 16))

        # URL
        field_label(form, "Website").grid(row=7, column=0, sticky="w")
        wrow = ctk.CTkFrame(form, fg_color="transparent")
        wrow.grid(row=8, column=0, sticky="ew", pady=(4, 16))
        self.f_url = text_field(wrow, "https://")
        self.f_url.pack(side="left", fill="x", expand=True)
        secondary_button(wrow, "Open ↗", self._open_url, width=70, height=40).pack(side="left", padx=(8, 0))

        # Notes
        field_label(form, "Notes").grid(row=9, column=0, sticky="w")
        self.f_notes = ctk.CTkTextbox(form, fg_color=FIELD, border_color=BORDER, border_width=1, corner_radius=10,
                                      text_color=TEXT, font=font(13), height=90, wrap="word")
        self.f_notes.grid(row=10, column=0, sticky="nsew", pady=(4, 0))
        form.grid_rowconfigure(10, weight=1)

        # footer
        foot = ctk.CTkFrame(form, fg_color="transparent")
        foot.grid(row=11, column=0, sticky="ew", pady=(20, 0))
        self.delete_btn = danger_button(foot, "Delete", self.delete_entry, width=90)
        self.delete_btn.pack(side="left")
        self.meta_label = ctk.CTkLabel(foot, text="", font=font(11), text_color=MUTED)
        self.meta_label.pack(side="left", padx=14)
        primary_button(foot, "Save", self.save_entry, width=120).pack(side="right")

        self.toast = ctk.CTkLabel(main, text="", font=font(12), text_color=SUCCESS, anchor="w", height=24)
        self.toast.pack(fill="x", pady=(10, 0))

    # ------------------------------------------------------------ list

    def refresh_list(self, select_id: str | None = None) -> None:
        if not self.vault:
            return
        for w in self.list_frame.winfo_children():
            w.destroy()
        self._rows.clear()

        query = self.search.get()
        results = self.vault.search(query)
        total = len(self.vault.entries)
        self.count_label.configure(text=f"ALL ITEMS · {total}" if not query.strip()
                                   else f"RESULTS · {len(results)} of {total}")

        if not results:
            msg = ("No passwords yet.\nClick “+ New password” to add one." if total == 0
                   else "No matches.")
            ctk.CTkLabel(self.list_frame, text=msg, text_color=MUTED, font=font(12),
                         justify="center").pack(pady=30)
            return
        for e in results:
            self._add_row(e)
        self._highlight(select_id)

    def _add_row(self, e: Entry) -> None:
        row = ctk.CTkFrame(self.list_frame, fg_color="transparent", corner_radius=10, height=58)
        row.pack(fill="x", pady=1, padx=(0, 4))
        av = ctk.CTkLabel(row, text=(e.name[:1] or "?").upper(), width=38, height=38, corner_radius=10,
                          fg_color=avatar_color(e.name), text_color="#FFFFFF", font=font(15, "bold"))
        av.pack(side="left", padx=10, pady=9)
        texts = ctk.CTkFrame(row, fg_color="transparent")
        texts.pack(side="left", fill="x", expand=True)
        name = ctk.CTkLabel(texts, text=e.name, font=font(13, "bold"), text_color=TEXT, anchor="w", height=18)
        name.pack(fill="x")
        user = ctk.CTkLabel(texts, text=e.username or "—", font=font(12), text_color=MUTED, anchor="w", height=16)
        user.pack(fill="x")

        def on_click(_=None, entry_id=e.id):
            self.select_entry(entry_id)

        def on_enter(_=None):
            if self.current_id != e.id:
                row.configure(fg_color=ROW_HOVER)

        def on_leave(_=None):
            x, y = row.winfo_pointerxy()
            w = row.winfo_containing(x, y)
            while w is not None and w is not row:
                w = w.master
            if w is None and self.current_id != e.id:
                row.configure(fg_color="transparent")

        for w in (row, av, texts, name, user):
            w.bind("<Button-1>", on_click)
            w.bind("<Enter>", on_enter)
            w.bind("<Leave>", on_leave)
            w.configure(cursor="hand2")
        self._rows[e.id] = row

    def _highlight(self, entry_id: str | None) -> None:
        for rid, row in self._rows.items():
            row.configure(fg_color=ROW_SELECTED if rid == entry_id else "transparent")

    # ------------------------------------------------------------ form

    def select_entry(self, entry_id: str) -> None:
        if not self.vault:
            return
        entry = next((e for e in self.vault.entries if e.id == entry_id), None)
        if entry:
            self._fill_form(entry)
            self._highlight(entry_id)

    def _set_entry_text(self, widget: ctk.CTkEntry, value: str) -> None:
        widget.delete(0, "end")
        if value:
            widget.insert(0, value)
        elif self.focus_get() is not widget._entry:
            # restore the placeholder for empty fields
            widget._activate_placeholder()

    def _fill_form(self, entry: Entry | None) -> None:
        self.current_id = entry.id if entry else None
        self.focus_set()  # move focus off fields so placeholders render
        self._set_entry_text(self.f_name, entry.name if entry else "")
        self._set_entry_text(self.f_user, entry.username if entry else "")
        self.f_pass.configure(show=MASK)
        self.show_btn.configure(text="Show")
        self._set_entry_text(self.f_pass, entry.password if entry else "")
        self._set_entry_text(self.f_url, entry.url if entry else "")
        self.f_notes.delete("1.0", "end")
        if entry:
            self.f_notes.insert("1.0", entry.notes)
        self.meter.update_for(entry.password if entry else "")
        self._update_header(entry)
        self.delete_btn.configure(state="normal" if entry else "disabled")

    def _update_header(self, entry: Entry | None) -> None:
        if entry:
            self.head_avatar.configure(text=(entry.name[:1] or "?").upper(), fg_color=avatar_color(entry.name))
            self.head_title.configure(text=entry.name)
            self.head_sub.configure(text=entry.url or entry.username or "Saved login")
            self.meta_label.configure(text="Updated " + time.strftime("%d %b %Y, %H:%M", time.localtime(entry.updated)))
        else:
            self.head_avatar.configure(text="+", fg_color=ACCENT)
            self.head_title.configure(text="New password")
            self.head_sub.configure(text="Fill in the details and press Save")
            self.meta_label.configure(text="Ctrl+S to save")

    def _toggle_show(self) -> None:
        showing = self.f_pass.cget("show") == ""
        self.f_pass.configure(show=MASK if showing else "")
        self.show_btn.configure(text="Show" if showing else "Hide")

    def _set_password(self, value: str) -> None:
        self.f_pass.delete(0, "end")
        self.f_pass.insert(0, value)
        self.meter.update_for(value)

    def _open_url(self) -> None:
        url = self.f_url.get().strip()
        if not url:
            return
        if "://" not in url:
            url = "https://" + url
        if url.lower().startswith(("http://", "https://")):
            webbrowser.open(url)

    def new_entry(self) -> None:
        self._fill_form(None)
        self._highlight(None)
        self.f_name.focus_set()

    def save_entry(self) -> None:
        if not self.vault:
            return
        name = self.f_name.get().strip()
        if not name:
            self.show_toast("Give the entry a name first (e.g. “Gmail”).", error=True)
            self.f_name.focus_set()
            return
        fields = dict(
            name=name,
            username=self.f_user.get().strip(),
            password=self.f_pass.get(),
            url=self.f_url.get().strip(),
            notes=self.f_notes.get("1.0", "end-1c"),
        )
        try:
            if self.current_id is None:
                entry = Entry(**fields)
                self.vault.add(entry)
            else:
                entry = next(e for e in self.vault.entries if e.id == self.current_id)
                for k, v in fields.items():
                    setattr(entry, k, v)
                self.vault.update(entry)
        except OSError as e:
            messagebox.showerror("Save failed", str(e), parent=self)
            return
        self.current_id = entry.id
        self.delete_btn.configure(state="normal")
        self._update_header(entry)
        self.refresh_list(select_id=entry.id)
        self.show_toast(f"✓  Saved “{entry.name}”")

    def delete_entry(self) -> None:
        if not self.vault or not self.current_id:
            return
        entry = next((e for e in self.vault.entries if e.id == self.current_id), None)
        if not entry or not messagebox.askyesno("Delete entry", f"Delete “{entry.name}”? This cannot be undone.",
                                                parent=self):
            return
        self.vault.delete(entry.id)
        self.refresh_list()
        self.new_entry()
        self.show_toast(f"Deleted “{entry.name}”")

    def show_toast(self, text: str, error: bool = False) -> None:
        if not hasattr(self, "toast") or not self.toast.winfo_exists():
            return
        self.toast.configure(text=text, text_color=DANGER if error else SUCCESS)
        if self._toast_job:
            self.after_cancel(self._toast_job)
        self._toast_job = self.after(4000, lambda: self.toast.winfo_exists() and self.toast.configure(text=""))

    # ------------------------------------------------------------ clipboard

    def copy(self, text: str, what: str, button: ctk.CTkButton | None = None) -> None:
        if not text:
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        self._clip_value = text
        if self._clip_job:
            self.after_cancel(self._clip_job)
        self._clip_job = self.after(CLIPBOARD_CLEAR_MS, self._clear_clipboard)
        self.show_toast(f"✓  {what} copied. Clipboard clears in {CLIPBOARD_CLEAR_MS // 1000}s.")
        if button is not None:
            old = button.cget("text")
            button.configure(text="✓", fg_color=SUCCESS, text_color="#FFFFFF")
            self.after(1200, lambda: button.winfo_exists() and button.configure(
                text=old, fg_color=SECONDARY, text_color=TEXT))

    def _clear_clipboard(self) -> None:
        self._clip_job = None
        if self._clip_value is None:
            return
        try:
            current = self.clipboard_get()
        except tk.TclError:
            current = None
        if current == self._clip_value:  # only wipe it if it still holds our secret
            self.clipboard_clear()
            self.clipboard_append("")
        self._clip_value = None

    # ------------------------------------------------------------ auto-lock

    def _on_activity(self, _=None) -> None:
        if self.vault:
            self._schedule_lock()

    def _schedule_lock(self) -> None:
        if self._lock_job:
            self.after_cancel(self._lock_job)
        self._lock_job = self.after(AUTO_LOCK_MS, self.lock)

    def lock(self) -> None:
        if self._lock_job:
            self.after_cancel(self._lock_job)
            self._lock_job = None
        for d in self._dialogs:
            if d.winfo_exists():
                d.destroy()
        self._dialogs.clear()
        self._clear_clipboard()
        if self.vault:
            self.vault.lock()
        self.vault = None
        self.current_id = None
        self.show_unlock()

    def _on_close(self) -> None:
        self._clear_clipboard()
        if self.vault:
            self.vault.lock()
        self.destroy()

    # ------------------------------------------------------------ dialogs

    def _dialog(self, title: str, width: int, height: int) -> ctk.CTkToplevel:
        d = ctk.CTkToplevel(self, fg_color=BG)
        d.title(title)
        d.resizable(False, False)
        x = self.winfo_rootx() + (self.winfo_width() - width) // 2
        y = self.winfo_rooty() + (self.winfo_height() - height) // 3
        d.geometry(f"{width}x{height}+{max(x, 0)}+{max(y, 0)}")
        d.transient(self)
        self._dialogs.append(d)

        def bring_up():
            if d.winfo_exists():
                d.lift()
                d.focus_force()
                try:
                    d.grab_set()
                except tk.TclError:
                    pass
        d.after(150, bring_up)
        return d

    def generator_dialog(self, on_use=None) -> None:
        d = self._dialog("Password generator", 500, 510)
        f = ctk.CTkFrame(d, fg_color="transparent")
        f.pack(fill="both", expand=True, padx=24, pady=22)

        ctk.CTkLabel(f, text="Generator", font=font(20, "bold"), text_color=TEXT, anchor="w").pack(fill="x")
        ctk.CTkLabel(f, text="Create a strong, random password or an easy-to-type passphrase.",
                     font=font(12), text_color=MUTED, anchor="w").pack(fill="x", pady=(2, 14))

        mode = ctk.StringVar(value="Password")
        ctk.CTkSegmentedButton(f, values=["Password", "Passphrase"], variable=mode, height=34,
                               font=font(13), selected_color=ACCENT, selected_hover_color=ACCENT_HOVER,
                               unselected_color=SECONDARY, unselected_hover_color=SECONDARY_HOVER,
                               fg_color=SECONDARY, text_color=TEXT,
                               command=lambda _: regen()).pack(fill="x")

        out_card = ctk.CTkFrame(f, fg_color=CARD, corner_radius=14, border_width=1, border_color=BORDER)
        out_card.pack(fill="x", pady=14)
        result = ctk.CTkLabel(out_card, text="", font=font(17, family=MONO_FAMILY), text_color=TEXT,
                              wraplength=400, justify="center")
        result.pack(fill="x", padx=16, pady=(18, 10))
        meter = StrengthMeter(out_card)
        meter.pack(fill="x", padx=16)
        info = ctk.CTkLabel(out_card, text="", font=font(11), text_color=MUTED)
        info.pack(pady=(2, 12))

        opts = ctk.CTkFrame(f, fg_color="transparent")
        opts.pack(fill="x")

        def slider_row(parent, label, lo, hi, init):
            row = ctk.CTkFrame(parent, fg_color="transparent")
            row.pack(fill="x", pady=(0, 10))
            ctk.CTkLabel(row, text=label, font=font(13), text_color=TEXT, width=70, anchor="w").pack(side="left")
            var = ctk.IntVar(value=init)
            val = ctk.CTkLabel(row, text=str(init), font=font(13, "bold"), text_color=TEXT, width=30)
            s = ctk.CTkSlider(row, from_=lo, to=hi, number_of_steps=hi - lo, variable=var,
                              progress_color=ACCENT, button_color=ACCENT, button_hover_color=ACCENT_HOVER,
                              fg_color=SECONDARY, command=lambda v: (val.configure(text=str(int(v))), regen()))
            s.pack(side="left", fill="x", expand=True, padx=8)
            val.pack(side="left")
            return var

        def switch(parent, text, init, r, c):
            var = ctk.BooleanVar(value=init)
            ctk.CTkSwitch(parent, text=text, variable=var, command=lambda: regen(), font=font(12), text_color=TEXT,
                          progress_color=ACCENT, fg_color=SECONDARY).grid(row=r, column=c, sticky="w", pady=4, padx=(0, 12))
            return var

        pw_opts = ctk.CTkFrame(opts, fg_color="transparent")
        length = slider_row(pw_opts, "Length", 8, 64, 20)
        g = ctk.CTkFrame(pw_opts, fg_color="transparent")
        g.pack(fill="x")
        upper = switch(g, "A-Z", True, 0, 0)
        lower = switch(g, "a-z", True, 0, 1)
        digits = switch(g, "0-9", True, 1, 0)
        symbols = switch(g, "!@#$", True, 1, 1)
        avoid = switch(g, "Avoid look-alikes (Il1O0)", False, 2, 0)

        pp_opts = ctk.CTkFrame(opts, fg_color="transparent")
        words = slider_row(pp_opts, "Words", 3, 12, 6)
        srow = ctk.CTkFrame(pp_opts, fg_color="transparent")
        srow.pack(fill="x", pady=(0, 6))
        ctk.CTkLabel(srow, text="Separator", font=font(13), text_color=TEXT, width=70, anchor="w").pack(side="left")
        sep = ctk.StringVar(value="-")
        ctk.CTkSegmentedButton(srow, values=["-", ".", "_", "space"], variable=sep, font=font(13),
                               selected_color=ACCENT, selected_hover_color=ACCENT_HOVER,
                               unselected_color=SECONDARY, unselected_hover_color=SECONDARY_HOVER,
                               fg_color=SECONDARY, text_color=TEXT,
                               command=lambda _: regen()).pack(side="left", padx=8)
        g2 = ctk.CTkFrame(pp_opts, fg_color="transparent")
        g2.pack(fill="x")
        cap = switch(g2, "Capitalize", False, 0, 0)
        num = switch(g2, "Add a number", False, 0, 1)

        current = {"value": ""}

        def regen():
            try:
                if mode.get() == "Password":
                    pp_opts.pack_forget()
                    pw_opts.pack(fill="x")
                    kw = dict(lower=lower.get(), upper=upper.get(), digits=digits.get(),
                              symbols=symbols.get(), avoid_ambiguous=avoid.get())
                    value = generate_password(length.get(), **kw)
                    bits = password_entropy_bits(length.get(), **kw)
                else:
                    pw_opts.pack_forget()
                    pp_opts.pack(fill="x")
                    separator = " " if sep.get() == "space" else sep.get()
                    value = generate_passphrase(words.get(), separator, cap.get(), num.get())
                    bits = passphrase_entropy_bits(words.get(), num.get())
            except ValueError as e:
                current["value"] = ""
                result.configure(text="—")
                info.configure(text=str(e))
                meter.set_bits(0)
                return
            current["value"] = value
            result.configure(text=value)
            meter.set_bits(bits)
            info.configure(text=f"≈ {bits:.0f} bits of entropy")

        btns = ctk.CTkFrame(f, fg_color="transparent")
        btns.pack(fill="x", side="bottom")
        secondary_button(btns, "↻  Regenerate", regen, width=130).pack(side="left")
        copy_btn = secondary_button(btns, "Copy", width=70)
        copy_btn.configure(command=lambda: self.copy(current["value"], "Generated password", copy_btn))
        copy_btn.pack(side="left", padx=8)
        if on_use:
            def use():
                if current["value"]:
                    on_use(current["value"])
                d.destroy()
            primary_button(btns, "Use password", use, width=130).pack(side="right")
        else:
            primary_button(btns, "Done", d.destroy, width=100).pack(side="right")

        regen()

    def change_master_dialog(self) -> None:
        if not self.vault:
            return
        d = self._dialog("Change master password", 440, 470)
        f = ctk.CTkFrame(d, fg_color="transparent")
        f.pack(fill="both", expand=True, padx=26, pady=24)
        ctk.CTkLabel(f, text="Change master password", font=font(20, "bold"), text_color=TEXT,
                     anchor="w").pack(fill="x")
        ctk.CTkLabel(f, text="Your vault will be re-encrypted with the new password.", font=font(12),
                     text_color=MUTED, anchor="w").pack(fill="x", pady=(2, 18))

        field_label(f, "Current password").pack(fill="x")
        cur = text_field(f, "Current master password", show=MASK)
        cur.pack(fill="x", pady=(4, 12))
        field_label(f, "New password").pack(fill="x")
        new1 = text_field(f, "New master password", show=MASK)
        new1.pack(fill="x", pady=(4, 0))
        meter = StrengthMeter(f)
        meter.pack(fill="x", pady=(8, 12))
        field_label(f, "Confirm new password").pack(fill="x")
        new2 = text_field(f, "Type it again", show=MASK)
        new2.pack(fill="x", pady=(4, 0))
        error = ctk.CTkLabel(f, text="", text_color=DANGER, font=font(12))
        error.pack(pady=(8, 0))
        new1.bind("<KeyRelease>", lambda _: meter.update_for(new1.get()))

        def apply(*_):
            if not self.vault:
                return
            btn.configure(text="Checking…", state="disabled")
            d.update_idletasks()
            ok = self.vault.verify_master_password(cur.get())
            btn.configure(text="Change password", state="normal")
            if not ok:
                error.configure(text="The current master password is wrong.")
                return
            if len(new1.get()) < MIN_MASTER_LEN:
                error.configure(text=f"Use at least {MIN_MASTER_LEN} characters.")
                return
            if new1.get() != new2.get():
                error.configure(text="The new passwords don't match.")
                return
            btn.configure(text="Re-encrypting…", state="disabled")
            d.update_idletasks()
            self.vault.change_master_password(new1.get())
            d.destroy()
            self.show_toast("✓  Master password changed")

        btn = primary_button(f, "Change password", apply)
        btn.pack(fill="x", side="bottom")
        d.bind("<Return>", apply)
        d.after(200, cur.focus_set)


ERROR_LOG = APP_DIR / "error.log"


def _report_error(exc: BaseException) -> None:
    """Write crashes to error.log and show them, since pythonw has no console."""
    import traceback
    text = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    try:
        with open(ERROR_LOG, "a", encoding="utf-8") as f:
            f.write(time.strftime("[%Y-%m-%d %H:%M:%S]\n") + text + "\n")
    except OSError:
        pass
    try:
        messagebox.showerror("Password Vault - error", f"{exc}\n\nDetails were saved to:\n{ERROR_LOG}")
    except Exception:
        pass


def main() -> None:
    try:
        app = App()
    except Exception as e:
        _report_error(e)
        raise
    app.report_callback_exception = lambda _t, e, _tb: _report_error(e)

    def bring_to_front():
        app.deiconify()
        app.lift()
        app.attributes("-topmost", True)
        app.after(400, lambda: app.attributes("-topmost", False))
        app.focus_force()
    app.after(250, bring_to_front)
    app.mainloop()


if __name__ == "__main__":
    main()
