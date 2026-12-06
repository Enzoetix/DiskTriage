"""DiskTriage desktop launcher. All analysis runs in a separate process."""
from datetime import datetime
import json
import multiprocessing
from pathlib import Path
import queue
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import __version__
from .backend import find_tools
from .desktop_support import (AnalysisJob, StateStore, build_config, case_overview, default_cases, load_library,
                              new_case_name, open_path, project_root)
from .integrity import verify_outputs
from .rules import DEFAULT_KEYWORDS


class DesktopApp:
    def __init__(self, root, state_store=None):
        self.root = root
        self.store = state_store or StateStore()
        self.state = self.store.load()
        self.job = None
        self.terminal = False
        self.exit_ticks = 0
        self.started = None
        self.close_after_job = False
        self.loading_case = False
        self.current_case = None
        self.library = []
        self.form_controls = []
        self.background = queue.Queue()
        self.root.title(f"DiskTriage {__version__}")
        height = min(930, max(700, self.root.winfo_screenheight() - 100))
        self.root.geometry(f"1140x{height}")
        self.root.minsize(980, 700)
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.theme = tk.StringVar(value=self.state.get("theme", "light"))
        self.values = {key: tk.StringVar(value=value) for key, value in {
            "image": "", "parent": self.state.get("parent", str(default_cases())), "name": new_case_name(), "filesystem": "auto",
            "max_file_mb": "64", "max_total_mb": "2048", "timeout": "120", "sector_size": "512",
            "max_files": "100000", "max_entries": "250000", "max_history": "10000", "offset": "",
            "model": "", "tsk_bin": "", "keywords": ",".join(DEFAULT_KEYWORDS)}.items()}
        self.stage = tk.StringVar(value="Ready for a new investigation")
        self.status = tk.StringVar(value="Choose a disk image to begin.")
        self.elapsed = tk.StringVar(value="")
        self.setup_status = tk.StringVar(value="Checking analysis tools…")
        self.stat_values = {name: tk.StringVar(value="—") for name in ("Files inventoried", "Flagged files", "Recovered files", "Source integrity")}
        self._style()
        self._build()
        self.show_page("analysis")
        self._load_default_library()
        threading.Thread(target=self._check_tools, args=(self.values["tsk_bin"].get(),), daemon=True).start()
        self.root.after(100, self._poll)

    def _style(self):
        dark = self.theme.get() == "dark"
        self.colors = {"canvas": "#141414" if dark else "#fafafa", "surface": "#1e1e1e" if dark else "#ffffff",
                       "ink": "#ededed" if dark else "#242424", "muted": "#ababab" if dark else "#737373",
                       "line": "#3b3b3b" if dark else "#dedede", "accent": "#e5e5e5" if dark else "#252525",
                       "inverse": "#242424" if dark else "#ffffff", "hover": "#2c2c2c" if dark else "#f0f0f0"}
        c = self.colors
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", font=("Segoe UI", 10), background=c["canvas"], foreground=c["ink"])
        style.configure("TFrame", background=c["canvas"])
        style.configure("Card.TFrame", background=c["surface"], bordercolor=c["line"], relief="solid", borderwidth=1)
        style.configure("Side.TFrame", background=c["surface"])
        style.configure("TLabel", background=c["canvas"], foreground=c["ink"])
        style.configure("Card.TLabel", background=c["surface"], foreground=c["ink"])
        style.configure("Muted.TLabel", foreground=c["muted"], background=c["canvas"], font=("Segoe UI", 9))
        style.configure("CardMuted.TLabel", foreground=c["muted"], background=c["surface"], font=("Segoe UI", 9))
        style.configure("Title.TLabel", font=("Segoe UI", 23, "bold"))
        style.configure("Heading.TLabel", font=("Segoe UI", 12, "bold"), background=c["surface"])
        style.configure("Metric.TLabel", font=("Segoe UI", 20, "bold"), background=c["surface"])
        style.configure("Brand.TLabel", font=("Segoe UI", 19, "bold"), background=c["surface"])
        style.configure("TButton", background=c["surface"], foreground=c["ink"], bordercolor=c["line"], padding=(12, 8), relief="flat")
        style.map("TButton", background=[("active", c["hover"])], foreground=[("disabled", c["muted"])])
        style.configure("Primary.TButton", background=c["accent"], foreground=c["inverse"], bordercolor=c["accent"], padding=(18, 10), font=("Segoe UI", 10, "bold"))
        style.map("Primary.TButton", background=[("disabled", c["line"]), ("active", c["muted"])], foreground=[("disabled", c["muted"]), ("active", c["inverse"])])
        style.configure("Nav.TButton", background=c["surface"], foreground=c["muted"], anchor="w", padding=(14, 13), borderwidth=0)
        style.configure("Selected.Nav.TButton", background=c["hover"], foreground=c["ink"])
        style.configure("TEntry", fieldbackground=c["surface"], foreground=c["ink"], bordercolor=c["line"], padding=7, insertcolor=c["ink"])
        style.map("TEntry", fieldbackground=[("readonly", c["surface"]), ("disabled", c["hover"])], foreground=[("disabled", c["muted"])])
        style.configure("TCombobox", fieldbackground=c["surface"], background=c["surface"], foreground=c["ink"], bordercolor=c["line"], padding=6)
        style.map("TCombobox", fieldbackground=[("readonly", c["surface"])], selectbackground=[("readonly", c["surface"])], selectforeground=[("readonly", c["ink"])])
        style.configure("TRadiobutton", background=c["canvas"], foreground=c["ink"])
        style.map("TRadiobutton", background=[("active", c["hover"])], foreground=[("active", c["ink"])])
        style.configure("TNotebook", background=c["canvas"], bordercolor=c["line"])
        style.configure("TNotebook.Tab", background=c["hover"], foreground=c["muted"], padding=(14, 8))
        style.map("TNotebook.Tab", background=[("selected", c["canvas"])], foreground=[("selected", c["ink"])])
        style.configure("TProgressbar", background=c["accent"], troughcolor=c["line"], borderwidth=0)
        style.configure("Treeview", background=c["surface"], fieldbackground=c["surface"], foreground=c["ink"], rowheight=34, bordercolor=c["line"])
        style.configure("Treeview.Heading", background=c["hover"], foreground=c["muted"], font=("Segoe UI", 9, "bold"), padding=8)
        style.map("Treeview", background=[("selected", c["accent"])], foreground=[("selected", c["inverse"])])
        self.root.configure(background=c["canvas"])
        if hasattr(self, "log"):
            self.log.configure(background=c["surface"], foreground=c["muted"], insertbackground=c["ink"])
        if hasattr(self, "analysis_canvas"):
            self.analysis_canvas.configure(background=c["canvas"])

    def change_theme(self):
        self._style()
        self.state["theme"] = self.theme.get()
        self._save()

    def _build(self):
        self.root.columnconfigure(1, weight=1)
        self.root.rowconfigure(0, weight=1)
        side = ttk.Frame(self.root, style="Side.TFrame", padding=(18, 28), width=198)
        side.grid(row=0, column=0, sticky="ns")
        side.grid_propagate(False)
        side.columnconfigure(0, weight=1)
        side.rowconfigure(6, weight=1)
        ttk.Label(side, text="DiskTriage.", style="Brand.TLabel").grid(row=0, column=0, sticky="w", pady=(0, 5))
        ttk.Label(side, text="EVIDENCE WORKSPACE", style="CardMuted.TLabel").grid(row=1, column=0, sticky="w", pady=(0, 28))
        self.nav = {}
        for row, (key, label) in enumerate((("analysis", "New analysis"), ("demos", "Demo images"), ("recent", "Recent cases")), 2):
            button = ttk.Button(side, text=label, style="Nav.TButton", command=lambda k=key: self.show_page(k))
            button.grid(row=row, column=0, sticky="ew", pady=3)
            self.nav[key] = button
        ttk.Button(side, text="Open existing case…", command=self.choose_existing).grid(row=5, column=0, sticky="ew", pady=(25, 0))
        ttk.Label(side, textvariable=self.setup_status, style="CardMuted.TLabel", wraplength=155).grid(row=7, column=0, sticky="w", pady=8)
        ttk.Label(side, text=f"Version {__version__}\nLocal analysis · No LLM", style="CardMuted.TLabel").grid(row=8, column=0, sticky="w")
        container = ttk.Frame(self.root, padding=(30, 22))
        container.grid(row=0, column=1, sticky="nsew")
        container.columnconfigure(0, weight=1)
        container.rowconfigure(1, weight=1)
        toolbar = ttk.Frame(container)
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 14))
        ttk.Label(toolbar, text="WORKSPACE  /  INVESTIGATIONS", style="Muted.TLabel").pack(side="left")
        for text, value in (("Light", "light"), ("Dark", "dark")):
            ttk.Radiobutton(toolbar, text=text, value=value, variable=self.theme, command=self.change_theme).pack(side="right", padx=6)
        self.pages = {}
        holder = ttk.Frame(container)
        holder.grid(row=1, column=0, sticky="nsew")
        holder.rowconfigure(0, weight=1)
        holder.columnconfigure(0, weight=1)
        for key in ("analysis", "demos", "recent"):
            page = ttk.Frame(holder)
            page.grid(row=0, column=0, sticky="nsew")
            page.columnconfigure(0, weight=1)
            self.pages[key] = page
        wrapper = self.pages["analysis"]
        wrapper.rowconfigure(0, weight=1); wrapper.columnconfigure(0, weight=1)
        self.analysis_canvas = tk.Canvas(wrapper, background=self.colors["canvas"], highlightthickness=0)
        self.analysis_canvas.grid(row=0, column=0, sticky="nsew")
        bar = ttk.Scrollbar(wrapper, command=self.analysis_canvas.yview)
        bar.grid(row=0, column=1, sticky="ns")
        self.analysis_canvas.configure(yscrollcommand=bar.set)
        body = ttk.Frame(self.analysis_canvas)
        body.columnconfigure(0, weight=1)
        item = self.analysis_canvas.create_window((0, 0), window=body, anchor="nw")
        self.analysis_canvas.bind("<Configure>", lambda e: self.analysis_canvas.itemconfigure(item, width=e.width))
        body.bind("<Configure>", lambda e: self.analysis_canvas.configure(scrollregion=self.analysis_canvas.bbox("all")))
        self.root.bind_all("<MouseWheel>", self._scroll_analysis, add="+")
        self._analysis_page(body)
        self._demo_page(self.pages["demos"])
        self._recent_page(self.pages["recent"])

    def _heading(self, parent, title, subtitle):
        ttk.Label(parent, text=title, style="Title.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(parent, text=subtitle, style="Muted.TLabel").grid(row=1, column=0, sticky="w", pady=(4, 18))

    def _field(self, parent, row, label, variable, browse=None, readonly=False):
        ttk.Label(parent, text=label, style="Card.TLabel").grid(row=row, column=0, sticky="w", pady=(0, 5))
        line = ttk.Frame(parent, style="Side.TFrame")
        line.grid(row=row + 1, column=0, sticky="ew", pady=(0, 13))
        line.columnconfigure(0, weight=1)
        entry = ttk.Entry(line, textvariable=variable, state="readonly" if readonly else "normal")
        entry.grid(row=0, column=0, sticky="ew")
        self.form_controls.append(entry)
        if browse:
            button = ttk.Button(line, text="Browse…", command=browse)
            button.grid(row=0, column=1, padx=(8, 0))
            self.form_controls.append(button)
        return entry

    def _analysis_page(self, page):
        self._heading(page, "New investigation", "Select an image. Review the evidence. Keep the original unchanged.")
        page.rowconfigure(5, weight=1)
        card = ttk.Frame(page, style="Card.TFrame", padding=20)
        card.grid(row=2, column=0, sticky="ew")
        card.columnconfigure(0, weight=1)
        ttk.Label(card, text="01   Evidence & case", style="Heading.TLabel").grid(row=0, column=0, sticky="w", pady=(0, 14))
        self._field(card, 1, "Disk image", self.values["image"], self.browse_image)
        bottom = ttk.Frame(card, style="Side.TFrame")
        bottom.grid(row=3, column=0, sticky="ew")
        bottom.columnconfigure(0, weight=2)
        bottom.columnconfigure(1, weight=1)
        location = ttk.Frame(bottom, style="Side.TFrame")
        location.grid(row=0, column=0, sticky="ew", padx=(0, 16)); location.columnconfigure(0, weight=1)
        self._field(location, 0, "Save cases in", self.values["parent"], self.browse_parent)
        name = ttk.Frame(bottom, style="Side.TFrame")
        name.grid(row=0, column=1, sticky="ew"); name.columnconfigure(0, weight=1)
        self._field(name, 0, "New case name", self.values["name"])
        ttk.Label(card, text="Raw images only: .img, .dd, .raw, .ima or .bin. Encrypted volumes are not supported.", style="CardMuted.TLabel").grid(row=4, column=0, sticky="w")
        actions = ttk.Frame(page)
        actions.grid(row=3, column=0, sticky="ew", pady=14)
        self.advanced_button = ttk.Button(actions, text="Advanced settings…", command=self.advanced)
        self.advanced_button.pack(side="left")
        self.run_button = ttk.Button(actions, text="Start analysis", style="Primary.TButton", command=self.start_analysis)
        self.run_button.pack(side="right")
        self.cancel_button = ttk.Button(actions, text="Cancel safely", command=self.cancel_analysis, state="disabled")
        self.cancel_button.pack(side="right", padx=8)
        progress = ttk.Frame(page, style="Card.TFrame", padding=18)
        progress.grid(row=4, column=0, sticky="ew")
        progress.columnconfigure(0, weight=1)
        row = ttk.Frame(progress, style="Side.TFrame")
        row.grid(row=0, column=0, sticky="ew"); row.columnconfigure(0, weight=1)
        ttk.Label(row, textvariable=self.stage, style="Heading.TLabel", wraplength=610).grid(row=0, column=0, sticky="w")
        ttk.Label(row, textvariable=self.elapsed, style="CardMuted.TLabel").grid(row=0, column=1, sticky="e")
        self.progress = ttk.Progressbar(progress, mode="indeterminate")
        self.progress.grid(row=1, column=0, sticky="ew", pady=12)
        ttk.Label(progress, textvariable=self.status, style="CardMuted.TLabel", wraplength=730).grid(row=2, column=0, sticky="w")
        metrics = ttk.Frame(progress, style="Side.TFrame")
        metrics.grid(row=3, column=0, sticky="ew", pady=(17, 2))
        for column, (label, value) in enumerate(self.stat_values.items()):
            metrics.columnconfigure(column, weight=1)
            cell = ttk.Frame(metrics, style="Side.TFrame")
            cell.grid(row=0, column=column, sticky="w")
            ttk.Label(cell, textvariable=value, style="Metric.TLabel").pack(anchor="w")
            ttk.Label(cell, text=label, style="CardMuted.TLabel").pack(anchor="w")
        logs = ttk.Frame(page)
        logs.grid(row=5, column=0, sticky="nsew", pady=(15, 0))
        logs.columnconfigure(0, weight=1); logs.rowconfigure(1, weight=1)
        ttk.Label(logs, text="ACTIVITY LOG", style="Muted.TLabel").grid(row=0, column=0, sticky="w", pady=(0, 7))
        self.log = tk.Text(logs, height=4, wrap="word", state="disabled", borderwidth=1, relief="solid", font=("Consolas", 9), padx=12, pady=10,
                           background=self.colors["surface"], foreground=self.colors["muted"], highlightthickness=0)
        self.log.grid(row=1, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(logs, command=self.log.yview); scroll.grid(row=1, column=1, sticky="ns")
        self.log.configure(yscrollcommand=scroll.set)
        results = ttk.Frame(page)
        results.grid(row=6, column=0, sticky="ew", pady=(12, 0))
        self.report_button = ttk.Button(results, text="Open dashboard ↗", command=self.open_report, state="disabled")
        self.report_button.pack(side="left")
        self.folder_button = ttk.Button(results, text="Open case folder", command=self.open_folder, state="disabled")
        self.folder_button.pack(side="left", padx=8)
        self.verify_button = ttk.Button(results, text="Verify saved outputs", command=self.verify_current, state="disabled")
        self.verify_button.pack(side="right")

    def advanced(self):
        if self.job:
            return
        window = tk.Toplevel(self.root)
        window.title("Analysis settings")
        width = min(760, self.root.winfo_screenwidth() - 60)
        height = min(820, self.root.winfo_screenheight() - 80)
        left = max(0, (self.root.winfo_screenwidth() - width) // 2)
        top = max(0, (self.root.winfo_screenheight() - height) // 2)
        window.geometry(f"{width}x{height}+{left}+{top}")
        window.resizable(True, True)
        window.transient(self.root); window.grab_set()
        body = ttk.Frame(window, padding=22); body.pack(fill="both", expand=True)
        ttk.Label(body, text="Analysis settings", style="Title.TLabel").pack(anchor="w")
        ttk.Label(body, text="Defaults are suitable for the included demonstrations.", style="Muted.TLabel").pack(anchor="w", pady=(4, 18))
        footer = ttk.Frame(body); footer.pack(side="bottom", fill="x")
        ttk.Button(footer, text="Done", style="Primary.TButton", command=window.destroy).pack(side="bottom", anchor="e", pady=5)
        ttk.Label(footer, text="Leave the model empty to use rules only. Limits and skipped content appear in the report.", style="Muted.TLabel", wraplength=600).pack(anchor="w", pady=8)
        tabs = ttk.Notebook(body); tabs.pack(fill="both", expand=True, pady=(0, 12))
        limits = ttk.Frame(tabs, padding=18); evidence = ttk.Frame(tabs, padding=18)
        tabs.add(limits, text="Scan limits"); tabs.add(evidence, text="Evidence & model")
        form = ttk.Frame(limits); form.pack(fill="x")
        fields = [("Per-file limit (MiB)", "max_file_mb"), ("Total read budget (MiB)", "max_total_mb"),
                  ("Native command timeout (s)", "timeout"),
                  ("Content file limit", "max_files"), ("Inventory entry limit", "max_entries"),
                  ("Browser visit limit", "max_history")]
        for i, (label, key) in enumerate(fields):
            column, row = (i % 2) * 2, i // 2
            ttk.Label(form, text=label, style="Muted.TLabel").grid(row=row * 2, column=column, sticky="w", padx=(0, 18), pady=(0, 3))
            ttk.Entry(form, textvariable=self.values[key], width=28).grid(row=row * 2 + 1, column=column, sticky="ew", padx=(0, 18), pady=(0, 10))
        extra = ttk.Frame(evidence); extra.pack(fill="x", pady=5); extra.columnconfigure(0, weight=1)
        ttk.Label(extra, text="Filesystem view (automatic is recommended)", style="Muted.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Combobox(extra, textvariable=self.values["filesystem"], state="readonly", values=("auto", "ntfs", "ext2", "ext3", "ext4", "fat12", "fat16", "fat32", "exfat", "ufs1", "ufs2")).grid(row=1, column=0, sticky="ew", pady=(3, 10))
        for i, (label, key, callback) in enumerate((("Keywords (comma-separated)", "keywords", None),
                ("Optional v2/v3 model · experimental ML", "model", self.browse_model),
                ("Custom Sleuth Kit bin folder (optional)", "tsk_bin", self.browse_tools),
                ("Sector size (bytes)", "sector_size", None),
                ("Partition offset (sectors, optional)", "offset", None))):
            ttk.Label(extra, text=label, style="Muted.TLabel").grid(row=i * 2 + 2, column=0, sticky="w")
            ttk.Entry(extra, textvariable=self.values[key]).grid(row=i * 2 + 3, column=0, sticky="ew", pady=(3, 9))
            if callback:
                ttk.Button(extra, text="Browse…", command=callback).grid(row=i * 2 + 3, column=1, padx=(7, 0), pady=(3, 9))

    def _demo_page(self, page):
        self._heading(page, "Demonstration library", "Public forensic fixtures with source notes, checksums and known limitations.")
        page.rowconfigure(3, weight=1)
        tools = ttk.Frame(page); tools.grid(row=2, column=0, sticky="ew", pady=(0, 12))
        ttk.Button(tools, text="Choose library folder…", command=self.choose_library).pack(side="left")
        self.demo_location = tk.StringVar(value="No library loaded")
        ttk.Label(tools, textvariable=self.demo_location, style="Muted.TLabel").pack(side="left", padx=12)
        self.demo_tree = ttk.Treeview(page, columns=("name", "size", "kind"), show="headings", selectmode="browse")
        for name, title, width in (("name", "Image", 380), ("size", "Size", 85), ("kind", "Filesystem", 110)):
            self.demo_tree.heading(name, text=title); self.demo_tree.column(name, width=width, minwidth=70)
        self.demo_tree.grid(row=3, column=0, sticky="nsew")
        self.demo_tree.bind("<<TreeviewSelect>>", self.demo_selected)
        self.demo_tree.bind("<Double-1>", lambda e: self.use_demo())
        self.demo_description = tk.StringVar(value="Choose a library to see available demonstration images.")
        ttk.Label(page, textvariable=self.demo_description, style="Muted.TLabel", wraplength=760, justify="left").grid(row=4, column=0, sticky="w", pady=16)
        actions = ttk.Frame(page); actions.grid(row=5, column=0, sticky="ew")
        ttk.Button(actions, text="Use selected image", style="Primary.TButton", command=self.use_demo).pack(side="left")
        ttk.Button(actions, text="Open library folder", command=self.open_library).pack(side="left", padx=10)
        self.demo_report_button = ttk.Button(actions, text="Open checked report", command=self.open_demo_report, state="disabled")
        self.demo_report_button.pack(side="left")

    def _recent_page(self, page):
        self._heading(page, "Recent investigations", "Reopen a saved dashboard or inspect the original case outputs.")
        page.rowconfigure(2, weight=1)
        self.recent_tree = ttk.Treeview(page, columns=("name", "image", "status"), show="headings", selectmode="browse")
        for key, title, width in (("name", "Case", 210), ("image", "Source image", 290), ("status", "Status", 170)):
            self.recent_tree.heading(key, text=title); self.recent_tree.column(key, width=width)
        self.recent_tree.grid(row=2, column=0, sticky="nsew")
        self.recent_tree.bind("<Double-1>", lambda e: self.open_recent())
        actions = ttk.Frame(page); actions.grid(row=3, column=0, sticky="w", pady=16)
        ttk.Button(actions, text="Open selected case", style="Primary.TButton", command=self.open_recent).pack(side="left")
        ttk.Button(actions, text="Open another case…", command=self.choose_existing).pack(side="left", padx=10)
        ttk.Label(page, text="Recent case locations are stored locally on this computer.", style="Muted.TLabel").grid(row=4, column=0, sticky="w")
        self._refresh_recent()

    def show_page(self, name):
        self.active_page = name
        self.pages[name].tkraise()
        for key, button in self.nav.items():
            button.configure(style="Selected.Nav.TButton" if key == name else "Nav.TButton")

    def _scroll_analysis(self, event):
        if self.active_page == "analysis" and event.widget.winfo_toplevel() == self.root and event.widget is not self.log:
            self.analysis_canvas.yview_scroll(-int(event.delta / 120), "units")
            return "break"

    def browse_image(self):
        selected = filedialog.askopenfilename(parent=self.root, title="Choose a raw disk image", filetypes=[("Raw disk images", "*.img *.dd *.raw *.ima *.bin"), ("All files", "*.*")])
        if selected: self.values["image"].set(selected)
        if selected: self.values["filesystem"].set("auto")

    def browse_parent(self):
        selected = filedialog.askdirectory(parent=self.root, title="Choose a case storage folder")
        if selected: self.values["parent"].set(selected)

    def browse_model(self):
        selected = filedialog.askopenfilename(parent=self.root, title="Choose a content-v2/v3 model", filetypes=[("JSON model", "*.json")])
        if selected: self.values["model"].set(selected)

    def browse_tools(self):
        selected = filedialog.askdirectory(parent=self.root, title="Sleuth Kit bin folder")
        if selected: self.values["tsk_bin"].set(selected)

    def _check_tools(self, directory):
        try:
            find_tools(directory or None)
            self.background.put(("setup", "Analysis tools available"))
        except Exception:
            self.background.put(("setup", "Tools not found. Set the Sleuth Kit folder in Advanced settings."))

    def start_analysis(self):
        if self.job or self.loading_case: return
        try:
            config = build_config({key: value.get() for key, value in self.values.items()})
            find_tools(config.tsk_bin)
        except (ValueError, OSError, RuntimeError) as exc:
            messagebox.showerror("Cannot start analysis", str(exc), parent=self.root); return
        self.state["parent"] = self.values["parent"].get(); self._save()
        self.job = AnalysisJob(config)
        self.started = time.monotonic(); self.terminal = False; self.exit_ticks = 0
        self.current_case = None
        for value in self.stat_values.values(): value.set("—")
        self.run_button.configure(state="disabled"); self.advanced_button.configure(state="disabled")
        for control in self.form_controls: control.configure(state="disabled")
        self.cancel_button.configure(state="normal")
        self.report_button.configure(state="disabled"); self.folder_button.configure(state="disabled"); self.verify_button.configure(state="disabled")
        self.stage.set("Starting analysis"); self.status.set("Analysis runs separately; you can keep using this window.")
        self._log("New case: " + config.output)
        self.progress.configure(mode="indeterminate"); self.progress.start(12)
        self.analysis_canvas.yview_moveto(.3)
        try:
            self.job.start()
        except Exception as exc:
            self.job = None; self._finish_error(str(exc))

    def cancel_analysis(self):
        if self.job:
            self.job.cancel(); self.cancel_button.configure(state="disabled")
            self.status.set("Cancellation requested. Final integrity verification and partial reporting can still take time.")
            self._log("Cancellation requested by the user.")

    def _log(self, text):
        self.log.configure(state="normal")
        self.log.insert("end", datetime.now().strftime("%H:%M:%S") + "  " + text + "\n")
        # Keep the live UI bounded; the case's audit file retains engine events.
        if int(self.log.index("end-1c").split(".")[0]) > 500:
            self.log.delete("1.0", "100.0")
        self.log.see("end"); self.log.configure(state="disabled")

    def _poll(self):
        try:
            while True:
                kind, payload = self.background.get_nowait()
                if kind == "setup": self.setup_status.set(payload)
                elif kind == "opened":
                    self.loading_case = False
                    self._display_result(payload[0], payload[1]); self.show_page("analysis")
                elif kind == "verify":
                    self.verify_button.configure(state="normal")
                    self._log(payload)
                    messagebox.showinfo("Output verification", payload, parent=self.root)
                elif kind == "error":
                    self.loading_case = False
                    if not self.job: self._idle()
                    messagebox.showerror("DiskTriage", payload, parent=self.root)
        except queue.Empty: pass
        if self.job:
            self.elapsed.set(f"{int(time.monotonic() - self.started)}s elapsed")
            try:
                while True:
                    event = self.job.events.get_nowait()
                    if event["event"] == "progress":
                        self.stage.set(event["text"]); self._log(event["text"])
                    elif event["event"] == "done":
                        self.terminal = True; self._display_result(event["output"], event["result"])
                    elif event["event"] == "error":
                        self.terminal = True; self._finish_error(event["text"]); self._log(event["traceback"])
            except queue.Empty: pass
            if not self.job.process.is_alive():
                self.exit_ticks += 1
                if self.terminal or self.exit_ticks >= 5:
                    if not self.terminal: self._finish_error(f"Analysis worker stopped unexpectedly (exit {self.job.process.exitcode}). Check disk space and the activity log.")
                    self.job.close(); self.job = None
                    self._idle()
                    if self.close_after_job: self.root.destroy(); return
        self.root.after(120, self._poll)

    def _idle(self):
        self.progress.stop(); self.run_button.configure(state="normal"); self.advanced_button.configure(state="normal")
        self.cancel_button.configure(state="disabled")
        for control in self.form_controls: control.configure(state="normal")

    def _finish_error(self, error):
        self._idle(); self.stage.set("Analysis could not complete"); self.status.set(error); self._log(error)

    def _display_result(self, folder, result):
        self.current_case = Path(folder)
        status = result.get("status", "unknown")
        titles = {"completed": "Analysis complete", "completed_with_warnings": "Complete · review coverage warnings",
                  "interrupted": "Cancelled · partial report saved", "failed": "Analysis failed · partial report saved",
                  "integrity_failed": "Source integrity check failed"}
        self.stage.set(titles.get(status, status))
        warnings = result.get("warnings") or []
        self.status.set(result.get("error") or f"{len(warnings)} warning(s). Open the dashboard to review coverage and findings.")
        for warning in warnings[:10]: self._log("Warning: " + warning)
        self._log("Case saved: " + str(folder))
        summary = result.get("summary") or {}
        for label, key in (("Files inventoried", "regular_files"), ("Flagged files", "flagged_files"), ("Recovered files", "recovered_files")):
            self.stat_values[label].set(str(summary.get(key, 0)))
        self.stat_values["Source integrity"].set("MATCH" if (result.get("integrity") or {}).get("verified") else "UNVERIFIED")
        self.progress.stop()
        self.report_button.configure(state="normal" if (self.current_case / "report.html").is_file() else "disabled")
        self.folder_button.configure(state="normal"); self.verify_button.configure(state="normal")
        recent = {"folder": str(folder), "image": result.get("image", ""), "status": status}
        self.state["recent"] = [recent] + [r for r in self.state.get("recent", []) if r.get("folder") != str(folder)][:19]
        self._save(); self._refresh_recent()
        self.root.after_idle(lambda: self.analysis_canvas.yview_moveto(1))
        if not self.job: self._idle()

    def choose_existing(self):
        if self.job:
            messagebox.showinfo("Analysis running", "Wait for this analysis to finish before opening another case.", parent=self.root); return
        folder = filedialog.askdirectory(parent=self.root, title="Choose an existing DiskTriage case folder")
        if folder: self._load_case(folder)

    def _load_case(self, folder):
        self.loading_case = True
        self.run_button.configure(state="disabled")
        def load():
            try:
                path = Path(folder)
                result = case_overview(path)
                self.background.put(("opened", (str(path), result)))
            except (OSError, ValueError) as exc: self.background.put(("error", str(exc)))
        threading.Thread(target=load, daemon=True).start()

    def _refresh_recent(self):
        if not hasattr(self, "recent_tree"): return
        self.recent_tree.delete(*self.recent_tree.get_children())
        for i, row in enumerate(self.state.get("recent", [])):
            self.recent_tree.insert("", "end", iid=str(i), values=(Path(row["folder"]).name, Path(row.get("image", "")).name, row.get("status", "unknown").replace("_", " ")))

    def open_recent(self):
        if self.job: return
        selected = self.recent_tree.selection()
        if selected: self._load_case(self.state["recent"][int(selected[0])]["folder"])

    def _load_default_library(self):
        location = self.state.get("library", str(project_root() / "demo/public-library"))
        if (Path(location) / "catalog.json").is_file(): self._load_library(location)

    def choose_library(self):
        folder = filedialog.askdirectory(parent=self.root, title="Choose a folder containing catalog.json")
        if folder: self._load_library(folder)

    def _load_library(self, folder):
        try:
            self.library = load_library(folder)
            self.state["library"] = str(folder); self._save()
            self.demo_tree.delete(*self.demo_tree.get_children())
            for i, item in enumerate(self.library):
                self.demo_tree.insert("", "end", iid=str(i), values=(item["name"], f"{item['size']/1048576:.1f} MiB", item.get("filesystem", "NTFS")))
            self.demo_location.set(f"{len(self.library)} images available")
            self.demo_description.set("Select an image to see what it demonstrates and its limitations.")
        except (OSError, ValueError, KeyError) as exc: messagebox.showerror("Cannot load library", str(exc), parent=self.root)

    def demo_selected(self, event=None):
        selected = self.demo_tree.selection()
        if not selected: return
        item = self.library[int(selected[0])]
        validation = item.get("validation_ntfs", item.get("validation", {}))
        checked = ("\n\nChecked analysis: " + validation.get("status", "not run").replace("_", " ") +
                   (" · source SHA-256 matched" if validation.get("integrity_verified") else ""))
        self.demo_description.set(item.get("description", "") + "\n\n" + item.get("limitations", "") +
                                  checked + "\n\nSource: " + item.get("source", "") + "\nLicense: " + item.get("license", "See included source documentation"))
        self.demo_report_button.configure(state="normal" if validation.get("report") else "disabled")

    def use_demo(self):
        if self.job: return
        selected = self.demo_tree.selection()
        if not selected:
            messagebox.showinfo("Choose an image", "Select a demonstration image first.", parent=self.root); return
        self.values["image"].set(self.library[int(selected[0])]["path"])
        self.values["filesystem"].set(self.library[int(selected[0])].get("filesystem_hint", "auto"))
        if self.values["filesystem"].get() != "auto":
            self.status.set("Known multi-filesystem fixture: the NTFS view is selected explicitly. See Advanced settings.")
        self.values["name"].set(new_case_name())
        self.show_page("analysis")

    def open_library(self):
        if self.state.get("library"): self._open(self.state["library"])

    def open_demo_report(self):
        selected = self.demo_tree.selection()
        if not selected: return
        item = self.library[int(selected[0])]
        relative = item.get("validation_ntfs", item.get("validation", {})).get("report")
        if not relative: return
        root = Path(self.state["library"]).resolve()
        target = (root / relative).resolve()
        if target.is_relative_to(root) and target.name == "report.html": self._open(target, True)

    def _open(self, path, browser=False):
        try: open_path(path, browser)
        except OSError as exc: messagebox.showerror("Could not open location", str(exc), parent=self.root)

    def open_report(self):
        if self.current_case: self._open(self.current_case / "report.html", True)

    def open_folder(self):
        if self.current_case: self._open(self.current_case)

    def verify_current(self):
        if not self.current_case: return
        folder = self.current_case
        self.verify_button.configure(state="disabled")
        def verify():
            try:
                result = verify_outputs(folder)
                text = f"All {result['checked']} recorded outputs match their hashes." if result["verified"] else "Verification failed:\n" + json.dumps(result, indent=2)
            except (OSError, ValueError) as exc: text = "Verification failed: " + str(exc)
            self.background.put(("verify", text))
        threading.Thread(target=verify, daemon=True).start()

    def _save(self):
        try: self.store.save(self.state)
        except OSError: pass  # A read-only profile must not prevent forensic analysis.

    def close(self):
        if self.job:
            if messagebox.askyesno("Analysis is running", "Cancel safely and close after the final integrity check?", parent=self.root):
                self.close_after_job = True; self.cancel_analysis()
            return
        self.root.destroy()


def main():
    multiprocessing.freeze_support()
    # Prevent Windows scaling the whole app as a blurry legacy bitmap.
    import os
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
        except (OSError, AttributeError):
            pass
    root = tk.Tk()
    icon = Path(__file__).parent / "assets" / "app.png"
    if icon.is_file():
        root._disktriage_icon = tk.PhotoImage(file=str(icon))
        root.iconphoto(True, root._disktriage_icon)
    DesktopApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
