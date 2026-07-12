import socket
import threading
import json
import os
import base64
import tkinter as tk
from tkinter import messagebox, filedialog
from collections import defaultdict
from functools import partial
import time

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat, PrivateFormat, NoEncryption,
    load_pem_public_key, load_pem_private_key,
)

SERVER_HOST = '127.0.0.1'
SERVER_PORT = 5555

# ═══════════════════════════════════════════════════════════════════════════════
#  Colour palette  (GitHub-Dark inspired)
# ═══════════════════════════════════════════════════════════════════════════════
BG       = '#0d1117'   # window / chat background
SIDEBAR  = '#161b22'   # left panel
INPUT_BG = '#21262d'   # entry / text-input area
MSG_SELF = '#1a3b26'   # own message bubble
MSG_OTH  = '#1c2128'   # received message bubble
SEL_BG   = '#1f3a5f'   # selected list item
HOV_BG   = '#21262d'   # hover
BORDER   = '#30363d'   # separator lines
BTN_GRN  = '#238636'
BTN_RED  = '#b91c1c'
BTN_BLU  = '#1f6feb'
BTN_GRY  = '#30363d'

FG       = '#e6edf3'   # primary text
FG2      = '#8b949e'   # secondary / muted text
ACCENT   = '#58a6ff'   # links / highlights
GREEN    = '#3fb950'   # online dot / success
RED      = '#f85149'   # error
YELLOW   = '#d29922'   # warning

F_TITLE  = ('Segoe UI', 17, 'bold')
F_H2     = ('Segoe UI', 12, 'bold')
F_H3     = ('Segoe UI', 10, 'bold')
F_BODY   = ('Segoe UI', 10)
F_SMALL  = ('Segoe UI', 9)
F_INPUT  = ('Segoe UI', 11)


# ═══════════════════════════════════════════════════════════════════════════════
#  Crypto helpers  (unchanged from original)
# ═══════════════════════════════════════════════════════════════════════════════

def derive_key(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32, salt=salt,
        iterations=480000, backend=default_backend()
    )
    return kdf.derive(password.encode('utf-8'))


def encrypt_private_key(private_key_pem_bytes, password):
    salt = os.urandom(16)
    key  = derive_key(password, salt)
    nonce = os.urandom(12)
    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce), backend=default_backend())
    enc = cipher.encryptor()
    ct  = enc.update(private_key_pem_bytes) + enc.finalize()
    return base64.b64encode(salt + nonce + ct + enc.tag).decode('utf-8')


def decrypt_private_key(encrypted_data_b64, password):
    raw   = base64.b64decode(encrypted_data_b64)
    salt  = raw[:16]; nonce = raw[16:28]
    ct    = raw[28:-16]; tag = raw[-16:]
    key   = derive_key(password, salt)
    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce, tag), backend=default_backend())
    dec = cipher.decryptor()
    return dec.update(ct) + dec.finalize()


def generate_rsa_key_pair():
    priv = rsa.generate_private_key(
        public_exponent=65537, key_size=2048, backend=default_backend()
    )
    pub = priv.public_key()
    priv_pem = priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    pub_pem  = pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    return priv, pub, priv_pem, pub_pem


def encrypt_aes(message_bytes, aes_key):
    nonce = os.urandom(12)
    c = Cipher(algorithms.AES(aes_key), modes.GCM(nonce), backend=default_backend())
    enc = c.encryptor()
    ct  = enc.update(message_bytes) + enc.finalize()
    return nonce, ct, enc.tag


def decrypt_aes(nonce, ciphertext, tag, aes_key):
    c = Cipher(algorithms.AES(aes_key), modes.GCM(nonce, tag), backend=default_backend())
    dec = c.decryptor()
    return dec.update(ciphertext) + dec.finalize()


def rsa_encrypt(public_key, data: bytes) -> bytes:
    return public_key.encrypt(
        data,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)
    )


def rsa_decrypt(private_key, data: bytes) -> bytes:
    return private_key.decrypt(
        data,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)
    )


# ═══════════════════════════════════════════════════════════════════════════════
#  UI helpers
# ═══════════════════════════════════════════════════════════════════════════════

def styled_button(parent, text, command, bg=BTN_GRY, fg=FG, font=F_BODY,
                  padx=12, pady=5, **kwargs):
    btn = tk.Button(
        parent, text=text, command=command, bg=bg, fg=fg,
        font=font, relief='flat', cursor='hand2',
        activebackground=bg, activeforeground=fg,
        padx=padx, pady=pady, bd=0, **kwargs
    )
    def _on_enter(e): btn.config(bg=_lighten(bg))
    def _on_leave(e): btn.config(bg=bg)
    btn.bind('<Enter>', _on_enter)
    btn.bind('<Leave>', _on_leave)
    return btn


def _lighten(hex_color):
    """Return a slightly lighter shade of a hex colour."""
    try:
        r = int(hex_color[1:3], 16)
        g = int(hex_color[3:5], 16)
        b = int(hex_color[5:7], 16)
        r = min(255, r + 20); g = min(255, g + 20); b = min(255, b + 20)
        return f'#{r:02x}{g:02x}{b:02x}'
    except Exception:
        return hex_color


def separator(parent, orient='horizontal', color=BORDER, **pack_kw):
    h = 1 if orient == 'horizontal' else None
    w = None if orient == 'horizontal' else 1
    f = tk.Frame(parent, bg=color, height=h, width=w)
    f.pack(**pack_kw)
    return f


# ═══════════════════════════════════════════════════════════════════════════════
#  Main client
# ═══════════════════════════════════════════════════════════════════════════════

class ChatClient:

    def __init__(self, master: tk.Tk):
        self.master = master
        self.master.title('VaultChat — Secure Chat')
        self.master.configure(bg=BG)
        self.master.minsize(960, 640)
        self._reset_state()
        self.build_login_screen()

    # ── state ──────────────────────────────────────────────────────────────────

    def _reset_state(self):
        self.sock               = None
        self.session_token      = None
        self.username           = None
        self.private_key        = None
        self.public_key         = None
        self.public_keys        = {}          # {username: b64_pem}
        self.my_groups          = []          # [{id, name, creator}, ...]
        self.group_keys         = {}          # {group_id: raw_32_byte_key}
        self._pending_group_key = None        # key held while awaiting group_id
        self.current_recipient  = None
        self.current_group_id   = None
        self.chat_mode          = '1-on-1'    # '1-on-1' | 'group'
        # History entries: dict with keys type/sender/content/is_self/ts/filename/filedata
        self.dm_history         = defaultdict(list)   # {username: [entry]}
        self.grp_history        = defaultdict(list)   # {group_id: [entry]}
        self.self_destruct_var  = tk.BooleanVar(value=False)
        self.self_destruct_secs = tk.IntVar(value=5)
        self.running            = False
        # widget refs (populated in build_chat_screen)
        self.sidebar_users_frame  = None
        self.sidebar_groups_frame = None
        self.chat_display         = None
        self.message_entry        = None
        self.header_label         = None
        self.status_label         = None

    # ── network ────────────────────────────────────────────────────────────────

    def connect(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((SERVER_HOST, SERVER_PORT))

    def send_json(self, data: dict):
        try:
            raw = json.dumps(data).encode('utf-8')
            self.sock.sendall(f'{len(raw):<8}'.encode('utf-8') + raw)
        except Exception as e:
            print(f'[send_json] {e}')

    def recv_json(self):
        try:
            hdr = b''
            while len(hdr) < 8:
                chunk = self.sock.recv(8 - len(hdr))
                if not chunk:
                    return None
                hdr += chunk
            length = int(hdr.decode('utf-8').strip())
            buf = b''
            while len(buf) < length:
                chunk = self.sock.recv(min(length - len(buf), 4096))
                if not chunk:
                    return None
                buf += chunk
            return json.loads(buf.decode('utf-8'))
        except Exception as e:
            print(f'[recv_json] {e}')
            return None

    # ══════════════════════════════════════════════════════════════════════════
    #  LOGIN SCREEN
    # ══════════════════════════════════════════════════════════════════════════

    def build_login_screen(self):
        self.clear_window()
        self.master.geometry('420x560')
        self.master.resizable(False, False)

        outer = tk.Frame(self.master, bg=BG)
        outer.place(relx=0.5, rely=0.5, anchor='center')

        # Logo / title block
        logo_frame = tk.Frame(outer, bg=BG)
        logo_frame.pack(pady=(0, 28))
        tk.Label(logo_frame, text='🔒', font=('Segoe UI', 36), bg=BG, fg=ACCENT).pack()
        tk.Label(logo_frame, text='VaultChat', font=F_TITLE, bg=BG, fg=FG).pack()
        tk.Label(logo_frame, text='End-to-end encrypted messaging',
                 font=F_SMALL, bg=BG, fg=FG2).pack(pady=(2, 0))

        # Card
        card = tk.Frame(outer, bg=SIDEBAR, bd=0,
                        highlightthickness=1, highlightbackground=BORDER)
        card.pack(padx=0, pady=0, ipadx=32, ipady=24)

        tk.Label(card, text='Username', font=F_H3, bg=SIDEBAR, fg=FG2,
                 anchor='w').pack(fill='x', pady=(0, 3))
        self.username_entry = self._make_entry(card, width=30)
        self.username_entry.pack(fill='x', pady=(0, 14))

        tk.Label(card, text='Password', font=F_H3, bg=SIDEBAR, fg=FG2,
                 anchor='w').pack(fill='x', pady=(0, 3))
        self.password_entry = self._make_entry(card, show='•', width=30)
        self.password_entry.pack(fill='x', pady=(0, 22))

        self.password_entry.bind('<Return>', lambda _: self.login())

        styled_button(card, 'Sign In', self.login, bg=BTN_GRN, fg='#ffffff',
                      font=F_H3).pack(fill='x', pady=(0, 8))
        styled_button(card, 'Create Account', self.register, bg=BTN_BLU,
                      fg='#ffffff', font=F_H3).pack(fill='x')

        self.login_status = tk.Label(outer, text='', font=F_SMALL, bg=BG, fg=RED)
        self.login_status.pack(pady=(10, 0))

    def _make_entry(self, parent, **kwargs):
        e = tk.Entry(parent, bg=INPUT_BG, fg=FG, insertbackground=FG,
                     relief='flat', font=F_INPUT,
                     highlightthickness=1, highlightbackground=BORDER,
                     highlightcolor=ACCENT, **kwargs)
        return e

    # ── auth logic ─────────────────────────────────────────────────────────────

    def login(self):
        username = self.username_entry.get().strip()
        password = self.password_entry.get().strip()
        if not username or not password:
            self.login_status.config(text='Please fill in both fields.')
            return
        self.login_status.config(text='Connecting…', fg=FG2)
        self.master.update_idletasks()

        try:
            self.connect()
        except Exception as e:
            self.login_status.config(text=f'Cannot connect to server: {e}', fg=RED)
            return

        self.username = username
        key_file = f'{username}_private.pem'
        if os.path.exists(key_file):
            with open(key_file, 'rb') as f:
                enc_b64 = f.read().decode('utf-8')
            try:
                pem = decrypt_private_key(enc_b64, password)
                self.private_key = load_pem_private_key(pem, password=None,
                                                         backend=default_backend())
                self.public_key  = self.private_key.public_key()
            except Exception:
                self.login_status.config(text='Wrong password or corrupted key.', fg=RED)
                self.sock.close()
                return
        else:
            (self.private_key, self.public_key,
             priv_pem, pub_pem) = generate_rsa_key_pair()
            with open(key_file, 'w') as f:
                f.write(encrypt_private_key(priv_pem, password))

        pub_b64 = base64.b64encode(
            self.public_key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        ).decode('utf-8')

        self.send_json({'action': 'login', 'username': username,
                        'password': password, 'public_key': pub_b64})
        response = self.recv_json()
        if response and response.get('status') == 'ok':
            self.session_token = response['session']
            self.public_keys   = response.get('public_keys', {})
            self.my_groups     = response.get('user_groups', [])
            self.build_chat_screen()
            # Fetch group keys for every group we belong to
            self._fetch_all_group_keys()
        else:
            msg = response.get('message', 'Login failed.') if response else 'No response from server.'
            self.login_status.config(text=msg, fg=RED)
            self.sock.close()

    def register(self):
        username = self.username_entry.get().strip()
        password = self.password_entry.get().strip()
        if not username or not password:
            self.login_status.config(text='Please fill in both fields.')
            return
        (_, _, priv_pem, pub_pem) = generate_rsa_key_pair()
        key_file = f'{username}_private.pem'
        with open(key_file, 'w') as f:
            f.write(encrypt_private_key(priv_pem, password))
        pub_b64 = base64.b64encode(pub_pem).decode('utf-8')
        try:
            self.connect()
        except Exception as e:
            self.login_status.config(text=f'Cannot connect to server: {e}', fg=RED)
            return
        self.send_json({'action': 'register', 'username': username,
                        'password': password, 'public_key': pub_b64})
        response = self.recv_json()
        self.sock.close()
        if response and response.get('status') == 'registered':
            self.login_status.config(text='Account created! You can now sign in.', fg=GREEN)
        else:
            msg = response.get('message', 'Registration failed.') if response else 'No response.'
            self.login_status.config(text=msg, fg=RED)

    # ══════════════════════════════════════════════════════════════════════════
    #  CHAT SCREEN
    # ══════════════════════════════════════════════════════════════════════════

    def build_chat_screen(self):
        self.clear_window()
        self.master.geometry('1060x700')
        self.master.resizable(True, True)

        root_frame = tk.Frame(self.master, bg=BG)
        root_frame.pack(fill='both', expand=True)

        self._build_sidebar(root_frame)
        self._build_chat_area(root_frame)

        self.running = True
        threading.Thread(target=self._recv_loop, daemon=True).start()
        self.send_json({'action': 'get_online_users', 'session': self.session_token})
        self.send_json({'action': 'get_my_groups',    'session': self.session_token})

    # ── sidebar ────────────────────────────────────────────────────────────────

    def _build_sidebar(self, parent):
        sb = tk.Frame(parent, bg=SIDEBAR, width=230)
        sb.pack(side='left', fill='y')
        sb.pack_propagate(False)

        # ── header
        hdr = tk.Frame(sb, bg=SIDEBAR)
        hdr.pack(fill='x', padx=14, pady=(16, 12))
        tk.Label(hdr, text='🔒 VaultChat', font=F_H2, bg=SIDEBAR, fg=ACCENT).pack(anchor='w')
        self.user_badge = tk.Label(hdr, text=f'@ {self.username}',
                                   font=F_SMALL, bg=SIDEBAR, fg=FG2)
        self.user_badge.pack(anchor='w', pady=(2, 0))

        separator(sb, fill='x', padx=0)

        # ── direct messages section
        dm_hdr = tk.Frame(sb, bg=SIDEBAR)
        dm_hdr.pack(fill='x', padx=14, pady=(10, 4))
        tk.Label(dm_hdr, text='DIRECT MESSAGES', font=('Segoe UI', 8, 'bold'),
                 bg=SIDEBAR, fg=FG2).pack(side='left')

        self.online_count_label = tk.Label(dm_hdr, text='', font=F_SMALL,
                                           bg=SIDEBAR, fg=FG2)
        self.online_count_label.pack(side='right')

        # scrollable users list
        users_outer = tk.Frame(sb, bg=SIDEBAR)
        users_outer.pack(fill='x', padx=6)
        self.sidebar_users_frame = tk.Frame(users_outer, bg=SIDEBAR)
        self.sidebar_users_frame.pack(fill='x')

        separator(sb, fill='x', padx=0, pady=(8, 0))

        # ── groups section
        grp_hdr = tk.Frame(sb, bg=SIDEBAR)
        grp_hdr.pack(fill='x', padx=14, pady=(10, 4))
        tk.Label(grp_hdr, text='GROUPS', font=('Segoe UI', 8, 'bold'),
                 bg=SIDEBAR, fg=FG2).pack(side='left')
        styled_button(grp_hdr, '+ New', self.create_group_dialog,
                      bg=BTN_GRY, fg=ACCENT, font=F_SMALL,
                      padx=6, pady=2).pack(side='right')

        groups_outer = tk.Frame(sb, bg=SIDEBAR)
        groups_outer.pack(fill='x', padx=6)
        self.sidebar_groups_frame = tk.Frame(groups_outer, bg=SIDEBAR)
        self.sidebar_groups_frame.pack(fill='x')

        # ── logout at bottom
        separator(sb, fill='x', padx=0, side='bottom')
        styled_button(sb, '⏻  Sign Out', self.logout,
                      bg=SIDEBAR, fg=RED, font=F_SMALL, padx=14, pady=10
                      ).pack(side='bottom', fill='x')

    def _sidebar_item(self, parent, label, icon, on_click, is_group=False):
        """Create a hoverable sidebar row and return the frame."""
        row = tk.Frame(parent, bg=SIDEBAR, cursor='hand2')
        row.pack(fill='x', pady=1)

        ico = tk.Label(row, text=icon, font=F_BODY, bg=SIDEBAR, fg=FG2, width=2)
        ico.pack(side='left', padx=(6, 4), pady=4)
        lbl = tk.Label(row, text=label, font=F_BODY, bg=SIDEBAR, fg=FG, anchor='w')
        lbl.pack(side='left', fill='x', expand=True)

        def select(e=None):
            self._deselect_all_sidebar()
            for w in (row, ico, lbl):
                w.config(bg=SEL_BG)
            on_click()

        def on_enter(e):
            if row.cget('bg') != SEL_BG:
                for w in (row, ico, lbl):
                    w.config(bg=HOV_BG)

        def on_leave(e):
            if row.cget('bg') != SEL_BG:
                for w in (row, ico, lbl):
                    w.config(bg=SIDEBAR)

        for w in (row, ico, lbl):
            w.bind('<Button-1>', select)
            w.bind('<Enter>', on_enter)
            w.bind('<Leave>', on_leave)

        row._widgets = (row, ico, lbl)   # store for deselect
        return row

    def _deselect_all_sidebar(self):
        for frame in (self.sidebar_users_frame, self.sidebar_groups_frame):
            if frame is None:
                continue
            for child in frame.winfo_children():
                try:
                    for w in child._widgets:
                        w.config(bg=SIDEBAR)
                except Exception:
                    pass

    def _refresh_users_sidebar(self, users: list):
        for w in self.sidebar_users_frame.winfo_children():
            w.destroy()
        for user in users:
            if user == self.username:
                continue
            u = user  # capture
            self._sidebar_item(
                self.sidebar_users_frame, u, '●',
                lambda name=u: self._select_dm(name)
            )
        count = sum(1 for u in users if u != self.username)
        self.online_count_label.config(text=f'{count} online')

    def _refresh_groups_sidebar(self, groups: list):
        for w in self.sidebar_groups_frame.winfo_children():
            w.destroy()
        for grp in groups:
            g = grp  # capture
            self._sidebar_item(
                self.sidebar_groups_frame, grp['name'], '#',
                lambda group=g: self._select_group(group)
            )

    # ── chat area ──────────────────────────────────────────────────────────────

    def _build_chat_area(self, parent):
        chat_root = tk.Frame(parent, bg=BG)
        chat_root.pack(side='right', fill='both', expand=True)

        # Header bar
        hdr = tk.Frame(chat_root, bg=SIDEBAR, height=52)
        hdr.pack(fill='x')
        hdr.pack_propagate(False)
        self.header_label = tk.Label(
            hdr, text='Select a conversation', font=F_H2,
            bg=SIDEBAR, fg=FG, anchor='w', padx=16
        )
        self.header_label.pack(side='left', fill='both', expand=True)
        self.header_sub = tk.Label(hdr, text='', font=F_SMALL, bg=SIDEBAR,
                                   fg=FG2, anchor='e', padx=16)
        self.header_sub.pack(side='right')

        separator(chat_root, fill='x')

        # Message display
        self.chat_display = tk.Text(
            chat_root, state='disabled', bg=BG, fg=FG,
            relief='flat', font=F_BODY, wrap='word',
            padx=8, pady=8, selectbackground=SEL_BG,
            insertbackground=FG, spacing1=2, spacing3=2
        )
        self.chat_display.pack(fill='both', expand=True)
        self._setup_chat_tags()

        # Scrollbar
        sb = tk.Scrollbar(self.chat_display, command=self.chat_display.yview,
                          bg=SIDEBAR, troughcolor=BG, bd=0, relief='flat',
                          width=8)
        self.chat_display.config(yscrollcommand=sb.set)
        sb.pack(side='right', fill='y')

        separator(chat_root, fill='x')

        # Input area
        input_area = tk.Frame(chat_root, bg=SIDEBAR, pady=10)
        input_area.pack(fill='x', padx=12)

        # Self-destruct row
        sd_row = tk.Frame(input_area, bg=SIDEBAR)
        sd_row.pack(fill='x', pady=(0, 6))

        self._sd_checkbox = tk.Checkbutton(
            sd_row, text='Self-destruct', variable=self.self_destruct_var,
            bg=SIDEBAR, fg=FG2, activebackground=SIDEBAR,
            activeforeground=FG2, selectcolor=INPUT_BG, font=F_SMALL,
            cursor='hand2'
        )
        self._sd_checkbox.pack(side='left')

        tk.Label(sd_row, text='after', font=F_SMALL, bg=SIDEBAR, fg=FG2).pack(side='left', padx=(8, 4))
        sd_entry = tk.Entry(
            sd_row, textvariable=self.self_destruct_secs, width=3,
            bg=INPUT_BG, fg=FG, insertbackground=FG, relief='flat',
            font=F_SMALL, justify='center',
            highlightthickness=1, highlightbackground=BORDER
        )
        sd_entry.pack(side='left')
        tk.Label(sd_row, text='seconds', font=F_SMALL, bg=SIDEBAR, fg=FG2).pack(side='left', padx=(4, 0))

        # Message entry row
        msg_row = tk.Frame(input_area, bg=SIDEBAR)
        msg_row.pack(fill='x')

        self.message_entry = tk.Text(
            msg_row, height=2, bg=INPUT_BG, fg=FG, insertbackground=FG,
            relief='flat', font=F_INPUT, wrap='word', padx=8, pady=6,
            highlightthickness=1, highlightbackground=BORDER,
            highlightcolor=ACCENT
        )
        self.message_entry.pack(side='left', fill='x', expand=True, padx=(0, 8))
        self.message_entry.bind('<Return>', self._on_enter_key)
        self.message_entry.bind('<Shift-Return>', lambda e: None)  # allow newlines with shift

        btn_col = tk.Frame(msg_row, bg=SIDEBAR)
        btn_col.pack(side='right')

        styled_button(btn_col, '📎 File', self.send_file,
                      bg=BTN_GRY, fg=FG, font=F_SMALL,
                      padx=10, pady=5).pack(pady=(0, 4))
        styled_button(btn_col, '➤ Send', self.send_message,
                      bg=BTN_GRN, fg='#ffffff', font=F_H3,
                      padx=10, pady=5).pack()

        # Status bar
        self.status_label = tk.Label(
            chat_root, text='', font=F_SMALL, bg=BG, fg=FG2,
            anchor='w', padx=12, pady=3
        )
        self.status_label.pack(fill='x')

    def _setup_chat_tags(self):
        d = self.chat_display

        # Own messages — right-leaning
        d.tag_configure('self_name',
                        foreground=ACCENT, font=('Segoe UI', 9, 'bold'),
                        justify='right')
        d.tag_configure('self_msg',
                        background=MSG_SELF, foreground=FG,
                        lmargin1=160, lmargin2=160, rmargin=8,
                        spacing1=4, spacing3=4, font=F_BODY)

        # Others' messages — left-leaning
        d.tag_configure('other_name',
                        foreground=GREEN, font=('Segoe UI', 9, 'bold'),
                        lmargin1=8)
        d.tag_configure('other_msg',
                        background=MSG_OTH, foreground=FG,
                        lmargin1=8, lmargin2=8, rmargin=160,
                        spacing1=4, spacing3=4, font=F_BODY)

        # File messages
        d.tag_configure('file_self',
                        foreground=YELLOW, font=('Segoe UI', 9, 'italic'),
                        lmargin1=160, rmargin=8, justify='right')
        d.tag_configure('file_other',
                        foreground=YELLOW, font=('Segoe UI', 9, 'italic'),
                        lmargin1=8, rmargin=160)

        # Timestamp
        d.tag_configure('ts_self',
                        foreground=FG2, font=F_SMALL,
                        justify='right', rmargin=8)
        d.tag_configure('ts_other',
                        foreground=FG2, font=F_SMALL, lmargin1=8)

        # System messages
        d.tag_configure('system',
                        foreground=FG2, font=('Segoe UI', 9, 'italic'),
                        justify='center', spacing1=6, spacing3=6)

        # Self-destruct notice
        d.tag_configure('destruct',
                        foreground=RED, font=('Segoe UI', 8, 'italic'),
                        justify='center')

    # ═══════════════════════════════════════════════════════════════════════════
    #  Conversation selection
    # ═══════════════════════════════════════════════════════════════════════════

    def _select_dm(self, username: str):
        self.current_recipient = username
        self.current_group_id  = None
        self.chat_mode         = '1-on-1'
        self.header_label.config(text=f'  ●  {username}')
        self.header_sub.config(text='Direct Message')
        self._load_history()

    def _select_group(self, group: dict):
        self.current_group_id  = group['id']
        self.current_recipient = None
        self.chat_mode         = 'group'
        self.header_label.config(text=f'  #  {group["name"]}')
        self.header_sub.config(text=f'Group · {group["creator"]}')
        # Ensure we have the group key
        if group['id'] not in self.group_keys:
            self.send_json({'action': 'get_encrypted_group_key',
                            'session': self.session_token,
                            'group_id': group['id']})
        self._load_history()

    # ═══════════════════════════════════════════════════════════════════════════
    #  Chat display helpers
    # ═══════════════════════════════════════════════════════════════════════════

    def _load_history(self):
        self.chat_display.config(state='normal')
        self.chat_display.delete('1.0', 'end')
        if self.chat_mode == '1-on-1':
            entries = self.dm_history.get(self.current_recipient, [])
        else:
            entries = self.grp_history.get(self.current_group_id, [])
        for entry in entries:
            self._render_entry(entry, scroll=False)
        self.chat_display.config(state='disabled')
        self.chat_display.see('end')

    def _render_entry(self, entry: dict, scroll=True):
        """Render a single history entry into the chat display (must be called with state=normal or will set it)."""
        was_disabled = str(self.chat_display.cget('state')) == 'disabled'
        if was_disabled:
            self.chat_display.config(state='normal')

        t = entry.get('type', 'text')
        is_self = entry.get('is_self', False)
        sender  = entry.get('sender', '?')
        ts      = entry.get('ts', '')

        if t == 'system':
            self.chat_display.insert('end', f'  {entry["content"]}  \n', 'system')

        elif t == 'text':
            name_tag = 'self_name' if is_self else 'other_name'
            msg_tag  = 'self_msg'  if is_self else 'other_msg'
            ts_tag   = 'ts_self'   if is_self else 'ts_other'
            display_name = 'You' if is_self else sender

            self.chat_display.insert('end', f' {display_name}  {ts} \n', name_tag)
            content = entry.get('content', '')
            self.chat_display.insert('end', f' {content} \n', msg_tag)
            self.chat_display.insert('end', '\n')

            # Schedule self-destruct visual removal if needed
            sd_secs = entry.get('destruct_after', 0)
            if entry.get('self_destruct') and sd_secs > 0:
                self.chat_display.insert('end', f' 💣 This message will disappear in {sd_secs}s \n',
                                         'destruct')
                self.chat_display.insert('end', '\n')

        elif t == 'file':
            file_tag = 'file_self' if is_self else 'file_other'
            fname    = entry.get('filename', 'file')
            fdata    = entry.get('filedata', '')
            display_name = 'You' if is_self else sender
            ts = entry.get('ts', '')

            self.chat_display.insert('end',
                f' 📎 {display_name} shared "{fname}"  {ts}  ', file_tag)

            save_btn = tk.Button(
                self.chat_display, text='Save',
                bg=BTN_BLU, fg='#ffffff', font=F_SMALL,
                relief='flat', padx=6, pady=1, cursor='hand2',
                command=partial(self._save_file, fname, fdata)
            )
            self.chat_display.window_create('end', window=save_btn)
            self.chat_display.insert('end', ' \n\n')

        if scroll:
            self.chat_display.see('end')
        if was_disabled:
            self.chat_display.config(state='disabled')

    def _append_entry(self, entry: dict, dm_key=None, grp_key=None):
        """Store entry in history and render it if the current chat matches."""
        if dm_key is not None:
            self.dm_history[dm_key].append(entry)
            visible = (self.chat_mode == '1-on-1' and self.current_recipient == dm_key)
        elif grp_key is not None:
            self.grp_history[grp_key].append(entry)
            visible = (self.chat_mode == 'group' and self.current_group_id == grp_key)
        else:
            return

        if visible:
            self._render_entry(entry)

    def _insert_system(self, text: str):
        self._render_entry({'type': 'system', 'content': text})

    def _set_status(self, text: str, color=FG2):
        if self.status_label:
            self.status_label.config(text=text, fg=color)

    # ═══════════════════════════════════════════════════════════════════════════
    #  Sending messages
    # ═══════════════════════════════════════════════════════════════════════════

    def _on_enter_key(self, event):
        # Return sends; Shift+Return inserts newline
        if not event.state & 0x1:   # no Shift
            self.send_message()
            return 'break'

    def send_message(self):
        content = self.message_entry.get('1.0', 'end').strip()
        if not content:
            return
        sd       = self.self_destruct_var.get()
        sd_secs  = self.self_destruct_secs.get() if sd else 0

        if self.chat_mode == '1-on-1':
            if not self.current_recipient:
                messagebox.showwarning('No Recipient', 'Select a user from the sidebar.')
                return
            success = self._send_dm(content, sd, sd_secs)
        else:
            if not self.current_group_id:
                messagebox.showwarning('No Group', 'Select a group from the sidebar.')
                return
            success = self._send_group_msg(content, sd, sd_secs)

        if success:
            self.message_entry.delete('1.0', 'end')
            ts = time.strftime('%H:%M')
            entry = {'type': 'text', 'sender': self.username, 'content': content,
                     'is_self': True, 'ts': ts,
                     'self_destruct': sd, 'destruct_after': sd_secs}
            if self.chat_mode == '1-on-1':
                self._append_entry(entry, dm_key=self.current_recipient)
                if sd and sd_secs > 0:
                    hist = self.dm_history[self.current_recipient]
                    self.master.after(
                        sd_secs * 1000,
                        lambda h=hist, e=entry: self._expire_message(h, e, self.current_recipient, None)
                    )
            else:
                self._append_entry(entry, grp_key=self.current_group_id)
                if sd and sd_secs > 0:
                    hist = self.grp_history[self.current_group_id]
                    gid  = self.current_group_id
                    self.master.after(
                        sd_secs * 1000,
                        lambda h=hist, e=entry, g=gid: self._expire_message(h, e, None, g)
                    )

    def send_file(self):
        if self.chat_mode == '1-on-1' and not self.current_recipient:
            messagebox.showwarning('No Recipient', 'Select a user first.')
            return
        if self.chat_mode == 'group' and not self.current_group_id:
            messagebox.showwarning('No Group', 'Select a group first.')
            return

        path = filedialog.askopenfilename()
        if not path:
            return
        fname = os.path.basename(path)
        with open(path, 'rb') as f:
            fdata_b64 = base64.b64encode(f.read()).decode('utf-8')

        if self.chat_mode == '1-on-1':
            self.send_json({'action': 'file', 'session': self.session_token,
                            'recipient': self.current_recipient,
                            'filename': fname, 'filedata': fdata_b64})
            entry = {'type': 'file', 'sender': self.username, 'filename': fname,
                     'filedata': fdata_b64, 'is_self': True, 'ts': time.strftime('%H:%M')}
            self._append_entry(entry, dm_key=self.current_recipient)
        else:
            self.send_json({'action': 'group_file', 'session': self.session_token,
                            'group_id': self.current_group_id,
                            'filename': fname, 'filedata': fdata_b64})
            entry = {'type': 'file', 'sender': self.username, 'filename': fname,
                     'filedata': fdata_b64, 'is_self': True, 'ts': time.strftime('%H:%M')}
            self._append_entry(entry, grp_key=self.current_group_id)

    def _send_dm(self, content: str, sd: bool, sd_secs: int) -> bool:
        pk_b64 = self.public_keys.get(self.current_recipient)
        if not pk_b64:
            messagebox.showerror('Encryption Error', "Recipient's public key not found.")
            return False
        recipient_pk = load_pem_public_key(base64.b64decode(pk_b64), backend=default_backend())
        aes_key = os.urandom(32)
        nonce, ct, tag = encrypt_aes(content.encode('utf-8'), aes_key)
        enc_content = base64.b64encode(nonce + ct + tag).decode('utf-8')
        enc_key_b64 = base64.b64encode(rsa_encrypt(recipient_pk, aes_key)).decode('utf-8')
        self.send_json({
            'action': 'message', 'session': self.session_token,
            'recipient': self.current_recipient,
            'encrypted_content': enc_content, 'encrypted_aes_key': enc_key_b64,
            'self_destruct': sd, 'destruct_after': sd_secs
        })
        return True

    def _send_group_msg(self, content: str, sd: bool, sd_secs: int) -> bool:
        gid = self.current_group_id
        if gid not in self.group_keys:
            messagebox.showerror('Encryption Error',
                                 'Group key not ready. Try selecting the group again.')
            return False
        aes_key = os.urandom(32)
        nonce, ct, tag = encrypt_aes(content.encode('utf-8'), aes_key)
        enc_content  = base64.b64encode(nonce + ct + tag).decode('utf-8')
        enc_aes_b64  = base64.b64encode(aes_key).decode('utf-8')   # relay via server (symmetric)
        self.send_json({
            'action': 'group_message', 'session': self.session_token,
            'group_id': gid,
            'encrypted_content': enc_content,
            'encrypted_message_aes_key': enc_aes_b64,
            'self_destruct': sd, 'destruct_after': sd_secs
        })
        return True

    # ═══════════════════════════════════════════════════════════════════════════
    #  Self-destruct
    # ═══════════════════════════════════════════════════════════════════════════

    def _expire_message(self, history: list, entry: dict, dm_key, grp_key):
        try:
            history.remove(entry)
        except ValueError:
            pass
        # Reload if we're looking at that conversation
        if dm_key and self.chat_mode == '1-on-1' and self.current_recipient == dm_key:
            self._load_history()
        elif grp_key and self.chat_mode == 'group' and self.current_group_id == grp_key:
            self._load_history()

    # ═══════════════════════════════════════════════════════════════════════════
    #  Receive loop  (background thread — all GUI via master.after)
    # ═══════════════════════════════════════════════════════════════════════════

    def _recv_loop(self):
        while self.running:
            try:
                msg = self.recv_json()
                if msg is None:
                    self.master.after(0, lambda: (
                        messagebox.showerror('Disconnected', 'Server closed the connection.'),
                        self.logout()
                    ))
                    break
                self.master.after(0, lambda m=msg: self._dispatch(m))
            except Exception as e:
                print(f'[recv_loop] {e}')
                break

    def _dispatch(self, msg: dict):
        action = msg.get('action') or msg.get('status')
        handlers = {
            'online_users_list':          self._h_online_users,
            'my_groups_list':             self._h_my_groups,
            'chat_message':               self._h_dm_message,
            'group_chat_message':         self._h_group_message,
            'file_message':               self._h_file_message,
            'group_file_message':         self._h_group_file_message,
            'encrypted_group_key_response': self._h_group_key,
            'group_created':              self._h_group_created,
            'new_group_notification':     self._h_new_group_notification,
        }
        handler = handlers.get(msg.get('action'))
        if handler:
            handler(msg)
        # 'ok' / 'fail' status responses are intentionally ignored (just server ACKs)

    # ── handlers ───────────────────────────────────────────────────────────────

    def _h_online_users(self, msg: dict):
        users = msg.get('users', [])
        self.public_keys.update({u: self.public_keys.get(u, '') for u in users})
        self._refresh_users_sidebar(users)
        # Update public keys for any new users
        self.send_json({'action': 'get_online_users', 'session': self.session_token})

    def _h_my_groups(self, msg: dict):
        self.my_groups = msg.get('groups', [])
        self._refresh_groups_sidebar(self.my_groups)
        self._fetch_all_group_keys()

    def _h_dm_message(self, msg: dict):
        sender = msg.get('from')
        try:
            enc_key  = base64.b64decode(msg['encrypted_aes_key'])
            aes_key  = rsa_decrypt(self.private_key, enc_key)
            raw      = base64.b64decode(msg['encrypted_content'])
            nonce    = raw[:12]; tag = raw[-16:]; ct = raw[12:-16]
            content  = decrypt_aes(nonce, ct, tag, aes_key).decode('utf-8')
        except Exception:
            content = '[Decryption failed]'

        ts    = time.strftime('%H:%M')
        sd    = msg.get('self_destruct', False)
        sd_s  = msg.get('destruct_after', 0)
        entry = {'type': 'text', 'sender': sender, 'content': content,
                 'is_self': False, 'ts': ts, 'self_destruct': sd, 'destruct_after': sd_s}
        self._append_entry(entry, dm_key=sender)

        if sd and sd_s > 0:
            hist = self.dm_history[sender]
            self.master.after(
                sd_s * 1000,
                lambda h=hist, e=entry, s=sender: self._expire_message(h, e, s, None)
            )

        # Ensure the sender's public key is available for future replies
        if sender not in self.public_keys:
            self.send_json({'action': 'get_public_keys',
                            'session': self.session_token,
                            'usernames': [sender]})

    def _h_group_message(self, msg: dict):
        sender   = msg.get('from')
        group_id = msg.get('group_id')
        try:
            aes_key = base64.b64decode(msg['encrypted_message_aes_key'])
            raw     = base64.b64decode(msg['encrypted_content'])
            nonce   = raw[:12]; tag = raw[-16:]; ct = raw[12:-16]
            content = decrypt_aes(nonce, ct, tag, aes_key).decode('utf-8')
        except Exception:
            content = '[Decryption failed]'

        ts    = time.strftime('%H:%M')
        sd    = msg.get('self_destruct', False)
        sd_s  = msg.get('destruct_after', 0)
        entry = {'type': 'text', 'sender': sender, 'content': content,
                 'is_self': False, 'ts': ts, 'self_destruct': sd, 'destruct_after': sd_s}
        self._append_entry(entry, grp_key=group_id)

        if sd and sd_s > 0:
            hist = self.grp_history[group_id]
            self.master.after(
                sd_s * 1000,
                lambda h=hist, e=entry, g=group_id: self._expire_message(h, e, None, g)
            )

    def _h_file_message(self, msg: dict):
        sender = msg.get('from')
        fname  = msg.get('filename', 'file')
        fdata  = msg.get('filedata', '')
        entry  = {'type': 'file', 'sender': sender, 'filename': fname,
                  'filedata': fdata, 'is_self': False, 'ts': time.strftime('%H:%M')}
        self._append_entry(entry, dm_key=sender)

    def _h_group_file_message(self, msg: dict):
        sender   = msg.get('from')
        group_id = msg.get('group_id')
        fname    = msg.get('filename', 'file')
        fdata    = msg.get('filedata', '')
        entry    = {'type': 'file', 'sender': sender, 'filename': fname,
                    'filedata': fdata, 'is_self': False, 'ts': time.strftime('%H:%M')}
        self._append_entry(entry, grp_key=group_id)

    def _h_group_key(self, msg: dict):
        group_id  = msg.get('group_id')
        enc_key_b64 = msg.get('encrypted_group_secret_key_b64')
        if not group_id or not enc_key_b64:
            return
        try:
            enc_key   = base64.b64decode(enc_key_b64)
            group_key = rsa_decrypt(self.private_key, enc_key)
            self.group_keys[group_id] = group_key
            self._set_status(f'Group key ready for {self._group_name(group_id)}', GREEN)
        except Exception as e:
            print(f'[group_key] Failed to decrypt group key for {group_id}: {e}')

    def _h_group_created(self, msg: dict):
        """Creator receives this after successfully creating a group."""
        group_id   = msg.get('group_id')
        group_name = msg.get('group_name', '')
        if group_id and self._pending_group_key is not None:
            self.group_keys[group_id] = self._pending_group_key
            self._pending_group_key   = None
        # Refresh group list
        self.send_json({'action': 'get_my_groups', 'session': self.session_token})
        self._set_status(f'Group "{group_name}" created!', GREEN)

    def _h_new_group_notification(self, msg: dict):
        """Another member was added to a group we're in."""
        group_id = msg.get('group_id')
        # Refresh groups list and fetch key
        self.send_json({'action': 'get_my_groups',          'session': self.session_token})
        self.send_json({'action': 'get_encrypted_group_key','session': self.session_token,
                        'group_id': group_id})

    # ═══════════════════════════════════════════════════════════════════════════
    #  Group management
    # ═══════════════════════════════════════════════════════════════════════════

    def _fetch_all_group_keys(self):
        for grp in self.my_groups:
            gid = grp['id']
            if gid not in self.group_keys:
                self.send_json({'action': 'get_encrypted_group_key',
                                'session': self.session_token,
                                'group_id': gid})

    def create_group_dialog(self):
        """Open a modal to create a new group."""
        # We need at least some users in public_keys besides ourselves
        others = [u for u in self.public_keys if u != self.username]
        if not others:
            messagebox.showwarning('No Users', 'No other users are online to add to a group.')
            return

        dlg = tk.Toplevel(self.master)
        dlg.title('Create Group')
        dlg.configure(bg=SIDEBAR)
        dlg.resizable(False, False)
        dlg.grab_set()

        pad = {'padx': 20, 'pady': 6}

        tk.Label(dlg, text='New Group', font=F_H2, bg=SIDEBAR, fg=FG).pack(padx=20, pady=(16, 4))

        tk.Label(dlg, text='Group name:', font=F_H3, bg=SIDEBAR, fg=FG2, anchor='w').pack(fill='x', **pad)
        name_var = tk.StringVar()
        name_entry = tk.Entry(dlg, textvariable=name_var, bg=INPUT_BG, fg=FG,
                              insertbackground=FG, relief='flat', font=F_INPUT,
                              highlightthickness=1, highlightbackground=BORDER,
                              highlightcolor=ACCENT, width=26)
        name_entry.pack(**pad)
        name_entry.focus_set()

        tk.Label(dlg, text='Select members (Ctrl+click for multiple):',
                 font=F_H3, bg=SIDEBAR, fg=FG2).pack(**pad)

        lb_frame = tk.Frame(dlg, bg=SIDEBAR)
        lb_frame.pack(**pad)
        lb = tk.Listbox(lb_frame, selectmode='multiple', bg=INPUT_BG, fg=FG,
                        selectbackground=SEL_BG, font=F_BODY,
                        relief='flat', highlightthickness=1,
                        highlightbackground=BORDER, width=24, height=min(len(others), 8))
        lb.pack(side='left', fill='both')
        lbsb = tk.Scrollbar(lb_frame, command=lb.yview, bg=SIDEBAR,
                            troughcolor=BG, bd=0, relief='flat', width=6)
        lbsb.pack(side='right', fill='y')
        lb.config(yscrollcommand=lbsb.set)
        for u in others:
            lb.insert('end', u)

        status_lbl = tk.Label(dlg, text='', font=F_SMALL, bg=SIDEBAR, fg=RED)
        status_lbl.pack()

        def do_create():
            gname = name_var.get().strip()
            if not gname:
                status_lbl.config(text='Group name is required.')
                return
            selected = [others[i] for i in lb.curselection()]
            if not selected:
                status_lbl.config(text='Select at least one member.')
                return

            members = selected + [self.username]
            group_secret_key = os.urandom(32)
            members_enc = {}
            missing = []
            for member in members:
                pk_b64 = self.public_keys.get(member)
                if not pk_b64:
                    missing.append(member)
                    continue
                pk  = load_pem_public_key(base64.b64decode(pk_b64), backend=default_backend())
                enc = rsa_encrypt(pk, group_secret_key)
                members_enc[member] = base64.b64encode(enc).decode('utf-8')

            if missing:
                status_lbl.config(text=f'No public key for: {", ".join(missing)}')
                return

            self._pending_group_key = group_secret_key
            self.send_json({
                'action': 'create_group', 'session': self.session_token,
                'group_name': gname, 'members_with_encrypted_keys': members_enc
            })
            dlg.destroy()

        btn_row = tk.Frame(dlg, bg=SIDEBAR)
        btn_row.pack(pady=(4, 16), padx=20, fill='x')
        styled_button(btn_row, 'Cancel', dlg.destroy, bg=BTN_GRY, fg=FG,
                      font=F_BODY, padx=14, pady=6).pack(side='left')
        styled_button(btn_row, 'Create Group', do_create, bg=BTN_GRN,
                      fg='#ffffff', font=F_H3, padx=14, pady=6).pack(side='right')

    # ═══════════════════════════════════════════════════════════════════════════
    #  Utilities
    # ═══════════════════════════════════════════════════════════════════════════

    def _group_name(self, group_id) -> str:
        for g in self.my_groups:
            if str(g['id']) == str(group_id):
                return g['name']
        return f'Group {group_id}'

    def _save_file(self, filename: str, filedata_b64: str):
        path = filedialog.asksaveasfilename(initialfile=filename)
        if path:
            with open(path, 'wb') as f:
                f.write(base64.b64decode(filedata_b64))
            messagebox.showinfo('Saved', f'File saved to:\n{path}')

    def logout(self):
        self.running = False
        if self.session_token:
            try:
                self.send_json({'action': 'logout', 'session': self.session_token})
            except Exception:
                pass
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
        self._reset_state()
        self.build_login_screen()

    def clear_window(self):
        for w in self.master.winfo_children():
            w.destroy()


# ═══════════════════════════════════════════════════════════════════════════════
#  Entry point
# ═══════════════════════════════════════════════════════════════════════════════

if __name__ == '__main__':
    root = tk.Tk()
    root.iconbitmap(default='')   # suppress default feather icon if possible
    app = ChatClient(root)
    root.mainloop()
