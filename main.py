#!/usr/bin/env python3

from __future__ import annotations

import os
import queue
import secrets
import subprocess
import sys
import threading
import tkinter as tk
from collections.abc import Callable
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

import qrcode
from Crypto.PublicKey import RSA
from PIL import ImageTk

from services.captcha import CaptchaService, CaptchaVerification
from services.file_service import decrypt_external_file
from api.client import (
    API_BASE_URL,
    ProgressCallback,
    RemoteSession,
    begin_remote_login,
    complete_remote_login,
    decrypt_received_file,
    decrypt_remote_file,
    encrypt_file_to_remote,
    list_received_shares,
    list_remote_files,
    logout_remote_user,
    register_remote_user,
    revoke_remote_share,
    share_remote_file,
)


def open_file_with_default_application(path: Path) -> None:
    if not path.is_file():
        raise FileNotFoundError(f"No existe el archivo descifrado: {path}")

    if sys.platform == "win32":
        startfile = getattr(os, "startfile", None)
        if startfile is None:
            raise RuntimeError("No está disponible el visor predeterminado de Windows.")
        startfile(str(path))
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(path)])
    elif sys.platform.startswith("linux"):
        subprocess.Popen(["xdg-open", str(path)])
    else:
        raise RuntimeError(f"No se pueden abrir archivos en la plataforma {sys.platform}.")


class CryptoApp(tk.Tk):
    def __init__(self, session: RemoteSession) -> None:
        super().__init__()
        CryptoApp._configure_styles(self)
        self.session = session
        self.user_id = session.id
        self.username = session.username
        self.private_key: RSA.RsaKey | None = session.private_key
        self.logged_out = False
        self.title(f"Cifrado de archivos AES + RSA - {self.username}")
        self.geometry("940x700")
        self.minsize(780, 600)
        self.protocol("WM_DELETE_WINDOW", self._close_app)

        self.results: queue.Queue[tuple[bool, str, str, Path | None]] = queue.Queue()
        self.progress_events: queue.Queue[tuple[str, int, int]] = queue.Queue()
        self.active_button: ttk.Button | None = None
        self.operation_buttons: list[ttk.Button] = []

        self.encrypt_input = tk.StringVar()

        self.decrypt_input = tk.StringVar()
        self.decrypt_key_file = tk.StringVar()
        self.decrypt_output = tk.StringVar()

        self.status = tk.StringVar(value="Selecciona una operación.")
        self.progress_stage = tk.StringVar(value="Elige una operación para comenzar.")
        self.progress_counter = tk.StringVar(value="0 / 0 etapas")
        self._build_ui()

    @staticmethod
    def _configure_styles(root: tk.Misc) -> None:
        style = ttk.Style(root)
        style.theme_use("clam")
        root.configure(background="#0b1120")
        style.configure(".", font=("Segoe UI", 10), foreground="#e5e7eb")
        style.configure("TFrame", background="#0b1120")
        style.configure("Card.TFrame", background="#111c2e")
        style.configure("TLabel", background="#0b1120", foreground="#e5e7eb")
        style.configure(
            "Header.TLabel",
            font=("Segoe UI", 19, "bold"),
            foreground="#f8fafc",
        )
        style.configure(
            "Muted.TLabel",
            foreground="#94a3b8",
        )
        style.configure(
            "PanelTitle.TLabel",
            background="#111c2e",
            foreground="#f8fafc",
            font=("Segoe UI", 10, "bold"),
        )
        style.configure(
            "TNotebook",
            background="#0b1120",
            borderwidth=0,
            tabmargins=(0, 0, 0, 0),
        )
        style.configure(
            "TNotebook.Tab",
            background="#172338",
            foreground="#94a3b8",
            padding=(18, 11),
            font=("Segoe UI", 10, "bold"),
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", "#111c2e"), ("active", "#1e2c43")],
            foreground=[("selected", "#5eead4"), ("active", "#f8fafc")],
        )
        style.configure(
            "TButton",
            background="#24344d",
            foreground="#e5e7eb",
            padding=(13, 9),
            borderwidth=0,
            font=("Segoe UI", 9, "bold"),
        )
        style.map(
            "TButton",
            background=[
                ("disabled", "#1c293d"),
                ("pressed", "#334155"),
                ("active", "#334155"),
            ],
            foreground=[("disabled", "#64748b"), ("active", "#ffffff")],
        )
        style.configure(
            "Primary.TButton",
            background="#0f9f92",
            foreground="#ffffff",
        )
        style.map(
            "Primary.TButton",
            background=[
                ("disabled", "#1c554f"),
                ("pressed", "#0f766e"),
                ("active", "#14b8a6"),
            ],
        )
        style.configure(
            "Danger.TButton",
            background="#3b2634",
            foreground="#fda4af",
            padding=(12, 8),
        )
        style.map(
            "Danger.TButton",
            background=[("pressed", "#7f1d1d"), ("active", "#572b3c")],
        )
        style.configure(
            "TEntry",
            fieldbackground="#111c2e",
            foreground="#f8fafc",
            insertcolor="#f8fafc",
            padding=8,
            borderwidth=1,
        )
        style.configure(
            "Treeview",
            background="#111c2e",
            fieldbackground="#111c2e",
            foreground="#e5e7eb",
            rowheight=31,
            borderwidth=0,
        )
        style.configure(
            "Treeview.Heading",
            background="#1e2c43",
            foreground="#cbd5e1",
            padding=(8, 8),
            font=("Segoe UI", 9, "bold"),
            relief="flat",
        )
        style.map(
            "Treeview",
            background=[("selected", "#115e59")],
            foreground=[("selected", "#ffffff")],
        )
        style.configure(
            "Horizontal.TProgressbar",
            background="#2dd4bf",
            troughcolor="#26364e",
            bordercolor="#26364e",
            lightcolor="#2dd4bf",
            darkcolor="#0f766e",
        )
        style.configure(
            "TLabelframe",
            background="#111c2e",
            foreground="#e5e7eb",
            bordercolor="#26364e",
        )
        style.configure(
            "TLabelframe.Label",
            background="#111c2e",
            foreground="#cbd5e1",
        )

    def _build_ui(self) -> None:
        container = ttk.Frame(self, padding=22)
        container.pack(fill="both", expand=True)

        heading_row = ttk.Frame(container)
        heading_row.pack(fill="x", pady=(0, 18))
        ttk.Label(
            heading_row,
            text=f"Bóveda segura  |  {self.username}",
            style="Header.TLabel",
        ).pack(side="left", anchor="w")
        self.logout_button = ttk.Button(
            heading_row,
            text="Cerrar sesión",
            command=self._logout,
            style="Danger.TButton",
        )
        self.logout_button.pack(side="right")

        notebook = ttk.Notebook(container)
        notebook.pack(fill="both", expand=True, pady=(0, 16))

        encrypt_tab = ttk.Frame(notebook, padding=14)
        decrypt_tab = ttk.Frame(notebook, padding=14)
        library_tab = ttk.Frame(notebook, padding=14)
        shared_tab = ttk.Frame(notebook, padding=14)
        notebook.add(encrypt_tab, text="Cifrar")
        notebook.add(decrypt_tab, text="Descifrar")
        notebook.add(library_tab, text="Mis archivos")
        notebook.add(shared_tab, text="Compartidos conmigo")

        self._build_encrypt_tab(encrypt_tab)
        self._build_decrypt_tab(decrypt_tab)
        self._build_library_tab(library_tab)
        self._build_shared_tab(shared_tab)

        self.operation_buttons = [
            self.encrypt_button,
            self.decrypt_button,
            self.decrypt_stored_button,
            self.share_button,
            self.revoke_share_button,
            self.decrypt_shared_button,
            self.refresh_library_button,
            self.refresh_shared_button,
        ]
        progress_panel = ttk.Frame(container, style="Card.TFrame", padding=(16, 13))
        progress_panel.pack(fill="x")
        progress_header = ttk.Frame(progress_panel, style="Card.TFrame")
        progress_header.pack(fill="x", pady=(0, 8))
        ttk.Label(
            progress_header,
            text="Actividad criptográfica",
            style="PanelTitle.TLabel",
        ).pack(side="left")
        ttk.Label(
            progress_header,
            textvariable=self.progress_counter,
            style="Muted.TLabel",
        ).pack(side="right")
        ttk.Label(
            progress_panel,
            textvariable=self.progress_stage,
            style="Muted.TLabel",
            anchor="w",
        ).pack(fill="x", pady=(0, 8))
        self.progress_bar = ttk.Progressbar(
            progress_panel,
            mode="determinate",
            maximum=1,
            value=0,
        )
        self.progress_bar.pack(fill="x", pady=(0, 8))
        ttk.Label(
            progress_panel,
            textvariable=self.status,
            style="Muted.TLabel",
            anchor="w",
            wraplength=840,
        ).pack(fill="x")

    def _add_file_row(
        self,
        parent: ttk.Frame,
        row: int,
        label: str,
        variable: tk.StringVar,
        browse_command: Callable[[], None],
    ) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", pady=7)
        entry = ttk.Entry(parent, textvariable=variable)
        entry.grid(row=row, column=1, sticky="ew", padx=(12, 8), pady=7)
        ttk.Button(parent, text="Examinar...", command=browse_command).grid(
            row=row, column=2, sticky="ew", pady=7
        )

    def _build_encrypt_tab(self, parent: ttk.Frame) -> None:
        parent.columnconfigure(1, weight=1)

        self._add_file_row(
            parent,
            0,
            "Archivo original",
            self.encrypt_input,
            self._choose_encrypt_input,
        )
        ttk.Label(
            parent,
            text=(
                "La clave privada RSA de esta cuenta ya se desbloqueó al iniciar "
                "sesión. El archivo se cifrará en este dispositivo y se enviará "
                f"al servidor:\n{API_BASE_URL}"
            ),
            wraplength=620,
        ).grid(row=1, column=0, columnspan=3, sticky="w", pady=(12, 8))

        self.encrypt_button = ttk.Button(
            parent,
            text="Cifrar y guardar en servidor",
            command=self._start_encryption,
            style="Primary.TButton",
        )
        self.encrypt_button.grid(row=2, column=0, columnspan=3, sticky="e", pady=(12, 0))

    def _build_decrypt_tab(self, parent: ttk.Frame) -> None:
        parent.columnconfigure(1, weight=1)

        self._add_file_row(
            parent,
            0,
            "Archivo cifrado (.enc)",
            self.decrypt_input,
            self._choose_decrypt_input,
        )
        self._add_file_row(
            parent,
            1,
            "Clave AES cifrada (.key.enc)",
            self.decrypt_key_file,
            self._choose_decrypt_key_file,
        )
        self._add_file_row(
            parent,
            2,
            "Guardar archivo descifrado como",
            self.decrypt_output,
            self._choose_decrypt_output,
        )

        ttk.Label(
            parent,
            text=(
                "Se utilizará la clave privada RSA desbloqueada al iniciar sesión. "
                "El nombre y la extensión de salida los eliges aquí."
            ),
            wraplength=620,
        ).grid(row=3, column=0, columnspan=3, sticky="w", pady=(12, 8))

        self.decrypt_button = ttk.Button(
            parent,
            text="Descifrar archivo",
            command=self._start_decryption,
            style="Primary.TButton",
        )
        self.decrypt_button.grid(row=4, column=0, columnspan=3, sticky="e", pady=(12, 0))

    def _build_library_tab(self, parent: ttk.Frame) -> None:
        parent.columnconfigure(0, weight=1)
        parent.rowconfigure(1, weight=1)
        ttk.Label(
            parent,
            text=(
                f"Archivos de {self.username} guardados en:\n"
                f"{API_BASE_URL}"
            ),
            wraplength=680,
        ).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 10))

        self.library = ttk.Treeview(
            parent,
            columns=("id", "name", "created", "size"),
            show="headings",
            selectmode="browse",
        )
        self.library.heading("id", text="ID")
        self.library.heading("name", text="Archivo original")
        self.library.heading("created", text="Guardado")
        self.library.heading("size", text="Tamaño")
        self.library.column("id", width=55, stretch=False, anchor="center")
        self.library.column("name", width=260)
        self.library.column("created", width=190)
        self.library.column("size", width=100, stretch=False, anchor="e")
        self.library.grid(row=1, column=0, columnspan=2, sticky="nsew")

        scrollbar = ttk.Scrollbar(parent, orient="vertical", command=self.library.yview)
        scrollbar.grid(row=1, column=2, sticky="ns")
        self.library.configure(yscrollcommand=scrollbar.set)
        self.library.bind("<Double-1>", self._on_library_double_click)

        self.refresh_library_button = ttk.Button(
            parent,
            text="Actualizar lista",
            command=self._refresh_library,
        )
        self.refresh_library_button.grid(row=2, column=0, sticky="w", pady=(12, 0))
        self.decrypt_stored_button = ttk.Button(
            parent,
            text="Descifrar seleccionado...",
            command=self._decrypt_selected_database_file,
            style="Primary.TButton",
        )
        self.decrypt_stored_button.grid(row=2, column=1, sticky="e", pady=(12, 0))
        self.share_button = ttk.Button(
            parent,
            text="Compartir seleccionado...",
            command=self._share_selected_file,
            style="Primary.TButton",
        )
        self.share_button.grid(row=3, column=1, sticky="e", pady=(8, 0))
        self.revoke_share_button = ttk.Button(
            parent,
            text="Retirar acceso...",
            command=self._revoke_selected_file,
            style="Danger.TButton",
        )
        self.revoke_share_button.grid(row=3, column=0, sticky="w", pady=(8, 0))
        self._refresh_library()

    def _build_shared_tab(self, parent: ttk.Frame) -> None:
        parent.columnconfigure(0, weight=1)
        parent.rowconfigure(1, weight=1)
        ttk.Label(
            parent,
            text="Archivos que otros usuarios han compartido contigo.",
            wraplength=680,
        ).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 10))
        self.shared_library = ttk.Treeview(
            parent,
            columns=("id", "owner", "name", "created", "size"),
            show="headings",
            selectmode="browse",
        )
        for column, title in (
            ("id", "ID"),
            ("owner", "Compartido por"),
            ("name", "Archivo"),
            ("created", "Fecha"),
            ("size", "Tamaño"),
        ):
            self.shared_library.heading(column, text=title)
        self.shared_library.column("id", width=55, stretch=False, anchor="center")
        self.shared_library.column("owner", width=120)
        self.shared_library.column("name", width=220)
        self.shared_library.column("created", width=170)
        self.shared_library.column("size", width=100, stretch=False, anchor="e")
        self.shared_library.grid(row=1, column=0, columnspan=2, sticky="nsew")
        scrollbar = ttk.Scrollbar(
            parent,
            orient="vertical",
            command=self.shared_library.yview,
        )
        scrollbar.grid(row=1, column=2, sticky="ns")
        self.shared_library.configure(yscrollcommand=scrollbar.set)
        self.shared_library.bind("<Double-1>", self._on_shared_double_click)
        self.refresh_shared_button = ttk.Button(
            parent,
            text="Actualizar lista",
            command=self._refresh_shared_files,
        )
        self.refresh_shared_button.grid(row=2, column=0, sticky="w", pady=(12, 0))
        self.decrypt_shared_button = ttk.Button(
            parent,
            text="Descifrar seleccionado...",
            command=self._decrypt_selected_shared_file,
            style="Primary.TButton",
        )
        self.decrypt_shared_button.grid(row=2, column=1, sticky="e", pady=(12, 0))
        self._refresh_shared_files()

    def _on_library_double_click(self, event: tk.Event) -> None:
        row = self.library.identify_row(event.y)
        if row:
            self.library.selection_set(row)
            self._decrypt_selected_database_file()

    def _refresh_library(self) -> None:
        entries = self.library.get_children()
        if entries:
            self.library.delete(*entries)
        try:
            files = list_remote_files(self.session)
        except (ConnectionError, RuntimeError, ValueError) as exc:
            self.status.set(f"No se pudo actualizar la lista: {exc}")
            return
        for entry in files:
            self.library.insert(
                "",
                "end",
                values=(
                    entry.id,
                    entry.original_name,
                    entry.created_at,
                    f"{entry.size_bytes:,} bytes",
                ),
            )

    def _refresh_shared_files(self) -> None:
        entries = self.shared_library.get_children()
        if entries:
            self.shared_library.delete(*entries)
        try:
            files = list_received_shares(self.session)
        except (ConnectionError, RuntimeError, ValueError) as exc:
            self.status.set(f"No se pudieron cargar los archivos compartidos: {exc}")
            return
        for entry in files:
            self.shared_library.insert(
                "",
                "end",
                values=(
                    entry.id,
                    entry.shared_by,
                    entry.original_name,
                    entry.created_at,
                    f"{entry.size_bytes:,} bytes",
                ),
            )

    def _share_selected_file(self) -> None:
        selection = self.library.selection()
        if not selection:
            messagebox.showerror(
                "No hay selección",
                "Selecciona un archivo de tu biblioteca.",
                parent=self,
            )
            return
        values = self.library.item(selection[0], "values")
        file_id = int(values[0])
        recipient = simpledialog.askstring(
            "Compartir archivo",
            "Nombre de usuario del destinatario:",
            parent=self,
        )
        if not recipient:
            return
        self._run_in_background(
            self.share_button,
            "Archivo compartido",
            lambda progress: self._share_file(file_id, recipient, progress),
        )

    def _share_file(
        self,
        file_id: int,
        recipient: str,
        progress: ProgressCallback,
    ) -> str:
        share_remote_file(file_id, recipient, self.session, progress)
        return f"Se compartió el archivo con {recipient}."

    def _revoke_selected_file(self) -> None:
        selection = self.library.selection()
        if not selection:
            messagebox.showerror(
                "No hay selección",
                "Selecciona un archivo de tu biblioteca.",
                parent=self,
            )
            return
        values = self.library.item(selection[0], "values")
        file_id = int(values[0])
        recipient = simpledialog.askstring(
            "Retirar acceso",
            "Nombre de usuario del destinatario:",
            parent=self,
        )
        if not recipient:
            return
        self._run_in_background(
            self.revoke_share_button,
            "Acceso retirado",
            lambda progress: self._revoke_share(file_id, recipient, progress),
        )

    def _revoke_share(
        self,
        file_id: int,
        recipient: str,
        progress: ProgressCallback,
    ) -> str:
        progress("Revocando el acceso en el servidor", 0, 1)
        revoke_remote_share(file_id, recipient, self.session)
        progress("Acceso revocado", 1, 1)
        return f"Se retiró el acceso de {recipient} a este archivo."

    def _on_shared_double_click(self, event: tk.Event) -> None:
        row = self.shared_library.identify_row(event.y)
        if row:
            self.shared_library.selection_set(row)
            self._decrypt_selected_shared_file()

    def _decrypt_selected_shared_file(self) -> None:
        selection = self.shared_library.selection()
        if not selection:
            messagebox.showerror(
                "No hay selección",
                "Selecciona un archivo compartido contigo.",
                parent=self,
            )
            return
        values = self.shared_library.item(selection[0], "values")
        share_id = int(values[0])
        original_name = str(values[2])
        output = filedialog.asksaveasfilename(
            title="Guardar archivo descifrado",
            initialdir=str(Path.home()),
            initialfile=original_name,
        )
        if not output:
            return
        destination = Path(output).expanduser().resolve()
        if not self._confirm_overwrite([destination]):
            return
        self._run_in_background(
            self.decrypt_shared_button,
            "Descifrado completado",
            lambda progress: self._decrypt_shared_file(
                share_id,
                destination,
                progress,
            ),
            open_after_success=destination,
        )

    def _decrypt_shared_file(
        self,
        share_id: int,
        output: Path,
        progress: ProgressCallback,
    ) -> str:
        destination = decrypt_received_file(share_id, output, self.session, progress)
        return f"Archivo descifrado correctamente:\n{destination}"

    def _choose_encrypt_input(self) -> None:
        selected = filedialog.askopenfilename(title="Seleccionar archivo para cifrar")
        if not selected:
            return
        self.encrypt_input.set(selected)

    def _choose_decrypt_input(self) -> None:
        selected = filedialog.askopenfilename(
            title="Seleccionar archivo cifrado",
            filetypes=[("Archivos cifrados", "*.enc"), ("Todos los archivos", "*")],
        )
        if not selected:
            return
        encrypted_file = Path(selected)
        self.decrypt_input.set(str(encrypted_file))
        companion_key = encrypted_file.with_suffix(".key.enc")
        if companion_key.is_file():
            self.decrypt_key_file.set(str(companion_key))
        if not self.decrypt_output.get():
            self.decrypt_output.set(str(encrypted_file.with_name(f"{encrypted_file.stem}_descifrado")))

    def _choose_decrypt_key_file(self) -> None:
        selected = filedialog.askopenfilename(
            title="Seleccionar clave AES cifrada",
            filetypes=[("Claves AES cifradas", "*.key.enc"), ("Todos los archivos", "*")],
        )
        if selected:
            self.decrypt_key_file.set(selected)

    def _choose_decrypt_output(self) -> None:
        encrypted_file = Path(self.decrypt_input.get()) if self.decrypt_input.get() else None
        initial_name = (
            f"{encrypted_file.stem}_descifrado" if encrypted_file else "archivo_descifrado"
        )
        selected = filedialog.asksaveasfilename(
            title="Guardar archivo descifrado",
            initialdir=str(encrypted_file.parent) if encrypted_file else str(Path.home()),
            initialfile=initial_name,
        )
        if selected:
            self.decrypt_output.set(selected)

    def _confirm_overwrite(self, paths: list[Path]) -> bool:
        existing = [str(path) for path in paths if path.exists()]
        if not existing:
            return True
        return messagebox.askyesno(
            "Confirmar reemplazo",
            "Estos archivos ya existen y se reemplazarán:\n\n"
            + "\n".join(existing)
            + "\n\n¿Quieres continuar?",
            parent=self,
        )

    def _start_encryption(self) -> None:
        source_text = self.encrypt_input.get().strip()
        if not source_text:
            messagebox.showerror(
                "Faltan datos",
                "Selecciona el archivo original.",
                parent=self,
            )
            return

        source = Path(source_text).expanduser().resolve()
        if not source.is_file():
            messagebox.showerror("Archivo no encontrado", f"No existe el archivo:\n{source}", parent=self)
            return

        self._run_in_background(
            self.encrypt_button,
            "Archivo cifrado en servidor",
            lambda progress: self._encrypt(source, progress),
        )

    def _encrypt(self, source: Path, progress: ProgressCallback) -> str:
        file_id = encrypt_file_to_remote(source, self.session, progress)
        return f"{source.name} se guardó cifrado en el servidor con el ID {file_id}."

    def _decrypt_selected_database_file(self) -> None:
        selection = self.library.selection()
        if not selection:
            messagebox.showerror(
                "No hay selección",
                "Selecciona un archivo de la biblioteca.",
                parent=self,
            )
            return

        values = self.library.item(selection[0], "values")
        file_id = int(values[0])
        original_name = str(values[1])

        output = filedialog.asksaveasfilename(
            title="Guardar archivo descifrado",
            initialdir=str(Path.home()),
            initialfile=original_name,
        )
        if not output:
            return
        destination = Path(output).expanduser().resolve()
        if not self._confirm_overwrite([destination]):
            return

        self._run_in_background(
            self.decrypt_stored_button,
            "Descifrado completado",
            lambda progress: self._decrypt_database_file(
                file_id,
                destination,
                progress,
            ),
            open_after_success=destination,
        )

    def _decrypt_database_file(
        self,
        file_id: int,
        output: Path,
        progress: ProgressCallback,
    ) -> str:
        destination = decrypt_remote_file(file_id, output, self.session, progress)
        return f"Archivo descifrado correctamente:\n{destination}"

    def _start_decryption(self) -> None:
        encrypted_text = self.decrypt_input.get().strip()
        key_text = self.decrypt_key_file.get().strip()
        output_text = self.decrypt_output.get().strip()
        if not all((encrypted_text, key_text, output_text)):
            messagebox.showerror(
                "Faltan datos",
                "Selecciona el archivo cifrado, su clave AES y la ruta de salida.",
                parent=self,
            )
            return

        encrypted_file = Path(encrypted_text).expanduser().resolve()
        key_file = Path(key_text).expanduser().resolve()
        output = Path(output_text).expanduser().resolve()
        for path, description in (
            (encrypted_file, "archivo cifrado"),
            (key_file, "clave AES cifrada"),
        ):
            if not path.is_file():
                messagebox.showerror(
                    "Archivo no encontrado",
                    f"No existe el {description}:\n{path}",
                    parent=self,
                )
                return
        if output in (encrypted_file, key_file):
            messagebox.showerror(
                "Salida no válida",
                "El archivo de salida no puede sobrescribir los archivos de entrada.",
                parent=self,
            )
            return
        if not self._confirm_overwrite([output]):
            return

        self._run_in_background(
            self.decrypt_button,
            "Descifrado completado",
            lambda progress: self._decrypt(
                encrypted_file,
                key_file,
                output,
                progress,
            ),
            open_after_success=output,
        )

    def _decrypt(
        self,
        encrypted_file: Path,
        key_file: Path,
        output: Path,
        progress: ProgressCallback,
    ) -> str:
        try:
            destination = decrypt_external_file(
                encrypted_file,
                key_file,
                self._require_private_key(),
                output,
                progress,
            )
        except ValueError as exc:
            raise ValueError(
                "No se pudo descifrar el archivo. Comprueba que pertenezca a "
                f"{self.username} y que no esté dañado. Detalle: {exc}"
            ) from exc
        return f"Archivo descifrado correctamente:\n{destination}"

    def _require_private_key(self) -> RSA.RsaKey:
        if self.private_key is None:
            raise RuntimeError("La sesión ya no tiene una clave privada desbloqueada.")
        return self.private_key

    def _run_in_background(
        self,
        button: ttk.Button,
        success_title: str,
        operation: Callable[[ProgressCallback], str],
        open_after_success: Path | None = None,
    ) -> None:
        if self.active_button is not None:
            return
        self.active_button = button
        for action_button in self.operation_buttons:
            action_button.configure(state="disabled")
        self.logout_button.configure(state="disabled")
        self.status.set("Procesando...")
        self.progress_stage.set("Preparando el proceso criptográfico...")
        self.progress_counter.set("0 / 0 etapas")
        self.progress_bar.configure(maximum=1, value=0)

        def report_progress(message: str, completed: int, total: int) -> None:
            self.progress_events.put((message, completed, total))

        def worker() -> None:
            try:
                result = operation(report_progress)
            except Exception as exc:
                self.results.put(
                    (False, f"{type(exc).__name__}: {exc}", success_title, None)
                )
            else:
                self.results.put((True, result, success_title, open_after_success))

        threading.Thread(target=worker, daemon=True).start()
        self.after(100, self._poll_results)

    def _poll_results(self) -> None:
        while True:
            try:
                stage, completed, total = self.progress_events.get_nowait()
            except queue.Empty:
                break
            self.progress_stage.set(stage)
            self.progress_counter.set(f"{completed} / {total} etapas")
            self.progress_bar.configure(maximum=max(total, 1), value=completed)

        try:
            succeeded, message, title, open_after_success = self.results.get_nowait()
        except queue.Empty:
            self.after(100, self._poll_results)
            return

        for action_button in self.operation_buttons:
            action_button.configure(state="normal")
        self.logout_button.configure(state="normal")
        self.active_button = None
        self.status.set(message.splitlines()[0])
        if succeeded:
            if title == "Archivo cifrado en servidor":
                self._refresh_library()
            if open_after_success is not None:
                should_open = messagebox.askyesno(
                    title,
                    f"{message}\n\n¿Quieres abrir el archivo con la aplicación predeterminada?",
                    parent=self,
                )
                if should_open:
                    try:
                        open_file_with_default_application(open_after_success)
                    except (OSError, RuntimeError) as exc:
                        messagebox.showerror(
                            "No se pudo abrir el archivo",
                            str(exc),
                            parent=self,
                        )
            else:
                messagebox.showinfo(title, message, parent=self)
        else:
            messagebox.showerror("No se pudo completar la operación", message, parent=self)

    def _logout(self) -> None:
        if not messagebox.askyesno(
            "Cerrar sesión",
            "¿Quieres cerrar la sesión actual?",
            parent=self,
        ):
            return
        try:
            logout_remote_user(self.session)
        except (ConnectionError, RuntimeError, ValueError) as exc:
            messagebox.showerror(
                "No se pudo cerrar sesión",
                str(exc),
                parent=self,
            )
            return
        self.private_key = None
        self.logged_out = True
        self.destroy()

    def _close_app(self) -> None:
        if self.active_button is not None:
            messagebox.showwarning(
                "Operación en curso",
                "Espera a que termine el proceso criptográfico antes de salir.",
                parent=self,
            )
            return
        self.private_key = None
        try:
            logout_remote_user(self.session)
        except (ConnectionError, RuntimeError, ValueError) as exc:
            messagebox.showwarning(
                "Sesión no cerrada en el servidor",
                f"La sesión local se cerrará, pero el token seguirá válido hasta que "
                f"expire:\n{exc}",
                parent=self,
            )
        self.destroy()


class CaptchaWidget(ttk.Frame):
    CANVAS_WIDTH = 210
    CANVAS_HEIGHT = 56
    BACKGROUND_COLOR = "#111c2e"
    BORDER_COLOR = "#26364e"
    TEXT_COLORS = (
        "#f8fafc",
        "#5eead4",
        "#93c5fd",
        "#fcd34d",
        "#fda4af",
        "#c4b5fd",
    )
    NOISE_COLORS = ("#1e293b", "#26364e", "#334155")
    FOREGROUND_LINE_COLOR = "#475569"
    FONT_FAMILIES = ("Courier", "Helvetica", "Times")

    def __init__(
        self,
        parent: tk.Misc,
        service: CaptchaService | None = None,
    ) -> None:
        super().__init__(parent)
        self.service = service if service is not None else CaptchaService()
        self._rng = secrets.SystemRandom()
        self.answer = tk.StringVar(master=self)

        top_row = ttk.Frame(self)
        top_row.pack(fill="x")
        self.canvas = tk.Canvas(
            top_row,
            width=self.CANVAS_WIDTH,
            height=self.CANVAS_HEIGHT,
            bg=self.BACKGROUND_COLOR,
            highlightthickness=1,
            highlightbackground=self.BORDER_COLOR,
        )
        self.canvas.pack(side="left")
        ttk.Button(top_row, text="Recargar", command=self.refresh).pack(
            side="left", padx=(8, 0)
        )

        ttk.Label(
            self,
            text="Introduce el código mostrado:",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(6, 2))
        self.entry = ttk.Entry(self, textvariable=self.answer)
        self.entry.pack(fill="x")
        self.refresh()

    def _render_challenge(self, code: str) -> None:
        self.canvas.delete("all")
        width = self.CANVAS_WIDTH
        height = self.CANVAS_HEIGHT

        for _ in range(45):
            x = self._rng.randint(2, width - 2)
            y = self._rng.randint(2, height - 2)
            radius = self._rng.randint(1, 2)
            color = self._rng.choice(self.NOISE_COLORS)
            self.canvas.create_oval(
                x - radius, y - radius, x + radius, y + radius, fill=color, outline=""
            )

        for _ in range(4):
            self.canvas.create_line(
                self._rng.randint(0, width // 3),
                self._rng.randint(4, height - 4),
                self._rng.randint((2 * width) // 3, width),
                self._rng.randint(4, height - 4),
                fill=self._rng.choice(self.NOISE_COLORS),
                width=self._rng.randint(1, 2),
            )

        padding_x = 15
        cell_width = (width - 2 * padding_x) / max(len(code), 1)
        for index, char in enumerate(code):
            x = padding_x + (index + 0.5) * cell_width + self._rng.randint(-4, 4)
            y = height / 2 + self._rng.randint(-5, 5)
            font = (
                self._rng.choice(self.FONT_FAMILIES),
                self._rng.randint(19, 22),
                "bold",
            )
            color = self._rng.choice(self.TEXT_COLORS)
            angle = self._rng.randint(-20, 20)
            try:
                self.canvas.create_text(
                    x, y, text=char, font=font, fill=color, angle=angle
                )
            except tk.TclError:
                self.canvas.create_text(x, y, text=char, font=font, fill=color)

        for _ in range(2):
            self.canvas.create_line(
                self._rng.randint(0, width // 4),
                self._rng.randint(6, height - 6),
                self._rng.randint((3 * width) // 4, width),
                self._rng.randint(6, height - 6),
                fill=self.FOREGROUND_LINE_COLOR,
                width=1,
                dash=(3, 2),
            )

    def refresh(self) -> None:
        challenge = self.service.new_challenge()
        self.answer.set("")
        self._render_challenge(challenge.code)

    def verify(self) -> CaptchaVerification:
        result = self.service.verify(self.answer.get())
        if result.requires_refresh:
            self.refresh()
        return result

    def has_input(self) -> bool:
        return bool(self.answer.get().strip())

    def focus_input(self) -> None:
        self.entry.focus_set()

    def bind_submit(self, callback: Callable[[tk.Event], None]) -> None:
        self.entry.bind("<Return>", callback)


class AccountLoginDialog(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        CryptoApp._configure_styles(self)
        self.title("Iniciar sesión")
        self.resizable(False, False)
        self.session: RemoteSession | None = None
        self.username = tk.StringVar()
        self.password = tk.StringVar()
        self._totp_qr_photo: ImageTk.PhotoImage | None = None
        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self._cancel)

    def _build_ui(self) -> None:
        frame = ttk.Frame(self, padding=26)
        frame.pack(fill="both", expand=True)
        ttk.Label(
            frame,
            text="Bóveda segura",
            style="Header.TLabel",
        ).grid(row=0, column=0, columnspan=2, sticky="w")
        ttk.Label(
            frame,
            text=f"Conexión segura | {API_BASE_URL}",
            style="Muted.TLabel",
        ).grid(
            row=1, column=0, columnspan=2, sticky="w", pady=(4, 16)
        )

        ttk.Label(frame, text="Usuario").grid(row=2, column=0, sticky="w", pady=6)
        ttk.Entry(frame, textvariable=self.username, width=30).grid(
            row=2, column=1, sticky="ew", padx=(12, 0), pady=6
        )

        ttk.Label(frame, text="Contraseña").grid(row=3, column=0, sticky="w", pady=6)
        password_entry = ttk.Entry(frame, textvariable=self.password, show="*")
        password_entry.grid(row=3, column=1, sticky="ew", padx=(12, 0), pady=6)
        password_entry.bind("<Return>", self._on_password_return)

        ttk.Label(frame, text="CAPTCHA").grid(row=4, column=0, sticky="nw", pady=(10, 6))
        self.captcha = CaptchaWidget(frame)
        self.captcha.grid(row=4, column=1, sticky="ew", padx=(12, 0), pady=6)
        self.captcha.bind_submit(self._on_captcha_return)

        buttons = ttk.Frame(frame)
        buttons.grid(row=5, column=0, columnspan=2, sticky="e", pady=(16, 0))
        ttk.Button(buttons, text="Crear usuario...", command=self._open_registration).pack(
            side="left", padx=(0, 8)
        )
        self.login_button = ttk.Button(
            buttons,
            text="Iniciar sesión",
            command=self._login,
            style="Primary.TButton",
        )
        self.login_button.pack(side="left")
        frame.columnconfigure(1, weight=1)

    def _on_password_return(self, _event: tk.Event) -> None:
        _ = _event
        if not self.captcha.has_input():
            self.captcha.focus_input()
            return
        self._login()

    def _on_captcha_return(self, _event: tk.Event) -> None:
        _ = _event
        self._login()

    def _login(self) -> None:
        username = self.username.get().strip()
        password = self.password.get()
        if not username or not password:
            messagebox.showerror(
                "Faltan datos",
                "Introduce tu usuario y contraseña.",
                parent=self,
            )
            return
        captcha_result = self.captcha.verify()
        if not captcha_result.valid:
            messagebox.showerror(
                "CAPTCHA no válido",
                captcha_result.error_message or "Introduce el código CAPTCHA correcto.",
                parent=self,
            )
            self.captcha.focus_input()
            return
        try:
            self.session = self._authenticate_with_totp(username, password)
        except (ConnectionError, RuntimeError, ValueError) as exc:
            self.password.set("")
            self.captcha.refresh()
            messagebox.showerror("No se pudo iniciar sesión", str(exc), parent=self)
            return
        if self.session is None:
            self.captcha.refresh()
            return
        self.password.set("")
        self.destroy()

    def _authenticate_with_totp(
        self,
        username: str,
        password: str,
    ) -> RemoteSession | None:
        challenge = begin_remote_login(username, password)
        if challenge.setup_required:
            if not challenge.totp_secret or not challenge.provisioning_uri:
                raise RuntimeError("El servidor no devolvió los datos de configuración TOTP.")
            self._show_totp_setup(challenge.totp_secret, challenge.provisioning_uri)
            prompt = "Introduce el código de 6 dígitos para confirmar la configuración."
            title = "Confirmar autenticador"
        else:
            prompt = (
                "Introduce el código actual de tu app autenticadora "
                "o un código de recuperación."
            )
            title = "Verificación en dos pasos"

        code = simpledialog.askstring(title, prompt, parent=self)
        if not code:
            return None
        session, recovery_codes = complete_remote_login(
            challenge.challenge_token,
            code.strip(),
            password,
        )
        if recovery_codes:
            self._show_recovery_codes(recovery_codes)
        return session

    def _show_totp_setup(self, secret: str, provisioning_uri: str) -> None:
        qr = qrcode.QRCode(
            error_correction=qrcode.constants.ERROR_CORRECT_M,
            box_size=6,
            border=4,
        )
        qr.add_data(provisioning_uri)
        qr.make(fit=True)
        qr_image = qr.make_image(fill_color="black", back_color="white").get_image()
        self._totp_qr_photo = ImageTk.PhotoImage(qr_image)

        dialog = tk.Toplevel(self)
        dialog.configure(background="#0b1120")
        dialog.title("Configurar autenticador TOTP")
        dialog.resizable(False, False)
        dialog.transient(self)
        dialog.grab_set()

        ttk.Label(
            dialog,
            text="Escanea este código QR con tu app autenticadora.",
            padding=(16, 14, 16, 8),
        ).pack()
        qr_label = ttk.Label(dialog, image=self._totp_qr_photo)
        qr_label.pack(padx=16, pady=8)
        ttk.Label(
            dialog,
            text="Si no puedes escanearlo, introduce manualmente esta clave:",
            padding=(16, 8, 16, 4),
        ).pack()

        secret_entry = ttk.Entry(dialog, width=36)
        secret_entry.insert(0, secret)
        secret_entry.configure(state="readonly")
        secret_entry.pack(padx=16, pady=(0, 8))

        buttons = ttk.Frame(dialog, padding=(16, 4, 16, 14))
        buttons.pack(fill="x")

        def copy_secret() -> None:
            dialog.clipboard_clear()
            dialog.clipboard_append(secret)

        ttk.Button(buttons, text="Copiar clave", command=copy_secret).pack(side="left")
        ttk.Button(buttons, text="Continuar", command=dialog.destroy).pack(side="right")
        dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
        dialog.wait_window()
        self._totp_qr_photo = None

    def _show_recovery_codes(self, recovery_codes: list[str]) -> None:
        dialog = tk.Toplevel(self)
        dialog.configure(background="#0b1120")
        dialog.title("Códigos de recuperación")
        dialog.resizable(False, False)
        dialog.transient(self)
        dialog.grab_set()

        ttk.Label(
            dialog,
            text=(
                "Guárdalos fuera de este equipo. Cada código sirve una sola vez "
                "y no volverán a mostrarse."
            ),
            wraplength=420,
            padding=12,
        ).pack(fill="x")
        codes_text = tk.Text(dialog, width=34, height=len(recovery_codes), wrap="none")
        codes_text.insert("1.0", "\n".join(recovery_codes))
        codes_text.configure(state="disabled")
        codes_text.pack(padx=12, pady=(0, 10))

        buttons = ttk.Frame(dialog, padding=(12, 0, 12, 12))
        buttons.pack(fill="x")

        def copy_codes() -> None:
            dialog.clipboard_clear()
            dialog.clipboard_append("\n".join(recovery_codes))

        ttk.Button(buttons, text="Copiar códigos", command=copy_codes).pack(side="left")
        ttk.Button(buttons, text="Continuar", command=dialog.destroy).pack(side="right")
        dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
        dialog.wait_window()

    def _open_registration(self) -> None:
        RegistrationDialog(self, self._register_user)

    def _register_user(
        self,
        username: str,
        password: str,
        confirmation: str,
        dialog: tk.Misc | None = None,
    ) -> bool:
        parent_window = dialog if dialog is not None else self
        if password != confirmation:
            messagebox.showerror(
                "Las contraseñas no coinciden",
                "Vuelve a escribir ambas contraseñas.",
                parent=parent_window,
            )
            return False
        try:
            register_remote_user(username, password)
            self.session = self._authenticate_with_totp(username, password)
        except (ConnectionError, RuntimeError, ValueError) as exc:
            messagebox.showerror("No se pudo crear el usuario", str(exc), parent=parent_window)
            return False
        if self.session is None:
            return False
        self.password.set("")
        self.destroy()
        return True

    def _cancel(self) -> None:
        self.session = None
        self.destroy()


class RegistrationDialog(tk.Toplevel):
    def __init__(
        self,
        parent: AccountLoginDialog,
        on_register: Callable[[str, str, str, tk.Misc | None], bool],
    ) -> None:
        super().__init__(parent)
        self.configure(background="#0b1120")
        self.parent_dialog = parent
        self.on_register = on_register
        self.title("Crear usuario")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        self.username = tk.StringVar()
        self.password = tk.StringVar()
        self.confirmation = tk.StringVar()
        frame = ttk.Frame(self, padding=18)
        frame.pack(fill="both", expand=True)
        fields = (
            ("Usuario", self.username, False),
            ("Contraseña", self.password, True),
            ("Repetir contraseña", self.confirmation, True),
        )
        entries: list[ttk.Entry] = []
        for row, (label, variable, hidden) in enumerate(fields):
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", pady=6)
            entry = ttk.Entry(
                frame,
                textvariable=variable,
                show="*" if hidden else "",
                width=30,
            )
            entry.grid(row=row, column=1, sticky="ew", padx=(12, 0), pady=6)
            entries.append(entry)
        entries[-1].bind("<Return>", self._on_confirmation_return)

        ttk.Label(frame, text="CAPTCHA").grid(
            row=len(fields), column=0, sticky="nw", pady=(10, 6)
        )
        self.captcha = CaptchaWidget(frame)
        self.captcha.grid(
            row=len(fields), column=1, sticky="ew", padx=(12, 0), pady=6
        )
        self.captcha.bind_submit(self._on_captcha_return)

        ttk.Button(
            frame,
            text="Crear cuenta",
            command=self._submit,
            style="Primary.TButton",
        ).grid(row=len(fields) + 1, column=0, columnspan=2, sticky="e", pady=(14, 0))
        frame.columnconfigure(1, weight=1)

    def _on_confirmation_return(self, _event: tk.Event) -> None:
        _ = _event
        if not self.captcha.has_input():
            self.captcha.focus_input()
            return
        self._submit()

    def _on_captcha_return(self, _event: tk.Event) -> None:
        _ = _event
        self._submit()

    def _submit(self) -> None:
        username = self.username.get().strip()
        password = self.password.get()
        confirmation = self.confirmation.get()
        if not username or not password or not confirmation:
            messagebox.showerror(
                "Faltan datos",
                "Completa el usuario y los dos campos de contraseña.",
                parent=self,
            )
            return
        if password != confirmation:
            messagebox.showerror(
                "Las contraseñas no coinciden",
                "Vuelve a escribir ambas contraseñas.",
                parent=self,
            )
            return
        captcha_result = self.captcha.verify()
        if not captcha_result.valid:
            messagebox.showerror(
                "CAPTCHA no válido",
                captcha_result.error_message or "Introduce el código CAPTCHA correcto.",
                parent=self,
            )
            self.captcha.focus_input()
            return
        self.password.set("")
        self.confirmation.set("")
        if not self.on_register(username, password, confirmation, self) and self.winfo_exists():
            self.captcha.refresh()


def main() -> None:
    while True:
        login = AccountLoginDialog()
        login.mainloop()
        session = login.session
        login.session = None
        del login
        if session is None:
            return
        app = CryptoApp(session)
        del session
        app.mainloop()
        logged_out = app.logged_out
        del app
        if not logged_out:
            return


if __name__ == "__main__":
    main()
