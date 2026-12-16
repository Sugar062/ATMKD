"""Basic provider setup with optional capabilities, secure headers and explicit calls."""
from __future__ import annotations
import json
import time
import tkinter as tk
from dataclasses import asdict
from tkinter import ttk, filedialog, simpledialog, messagebox
from ai_core.analyzer import configure_analyzer, get_analyzer, is_configured, reset_analyzer
from ai_core.providers.openai_compatible import CaptureOpenAIAnalyzer
from ai_core.providers.local_qwen import LocalQwenAnalyzer
from secure_wave.ai.config_import import read_config, import_provider
from secure_wave.ai.credentials import delete_key, read_key, read_headers, store_key, store_headers
from secure_wave.ai.provider import OpenAICompatible, ProviderSettings, ProviderError, origin, validate_headers
from gui.folders import open_folder
from application.wifi_evidence.storage import prepare_root
from gui.components import Page, Tooltip, detail_dialog, text_dialog, tree
from secure_wave.infrastructure.processes import dependency_status

PROTOCOLS={"Chat Completions API":"chat_completions","Responses API":"responses"}
HINTS={
 "name":"A label you recognize, for example Xingchi API. No request is sent when saving.",
 "api_protocol":"Match your provider's supported wire protocol. The app never silently switches protocols.",
 "base_url":"API prefix, for example https://provider.example/v1. TLS verification remains enabled.",
 "model":"Enter a model ID manually or fetch the catalog. Catalog availability does not prove inference permission.",
 "model_catalog_url":"Optional full models endpoint. A different origin needs explicit confirmation before credentials are sent.",
 "timeout":"Request timeout in seconds (1–180). A timed-out request may already have been billed.",
 "temperature":"Only used when Send Temperature is enabled and the model supports it.",
 "max_output_tokens":"Output limit. Responses uses max_output_tokens; Chat uses the selected supported token parameter.",
 "token_parameter":"Chat only: omit or select max_completion_tokens/max_tokens according to provider documentation.",
 "response_format":"Prompt-only JSON works without structured-output support; enable JSON modes only if supported.",
 "retries":"Retry at most once for model-catalog GET. Inference is never automatically retried.",
 "stream":"Optional SSE for providers that support/require it. Off by default; no automatic streaming fallback."}


class SettingsPage(Page):
    def __init__(self,parent,app):
        super().__init__(parent,app,"Settings")
        self.button("Save Settings",self.save)
        self.button("Test Connection",self.test)
        self.button("Fetch Models",self.fetch)
        self.button("Import Configuration",self.import_config)
        self.button("Application Status",self.diagnostics)
        outer=ttk.Frame(self);outer.pack(fill="both",expand=True,padx=12,pady=8)
        canvas=tk.Canvas(outer,highlightthickness=0,background="#F4F7FB")
        scrollbar=ttk.Scrollbar(outer,orient="vertical",command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set);scrollbar.pack(side="right",fill="y");canvas.pack(side="left",fill="both",expand=True)
        form=ttk.Frame(canvas,padding=10);window=canvas.create_window((0,0),window=form,anchor="nw")
        form.bind("<Configure>",lambda e:canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>",lambda e:canvas.itemconfigure(window,width=e.width))
        self.values={};self.controls={};self.headers=read_headers();self.headers_changed=False
        existing=asdict(ProviderSettings(**(app.service.repository.provider_settings() or {})))
        self.saved_base=existing["base_url"]
        ttk.Label(form,text="Basic Settings",style="Section.TLabel").grid(row=0,column=0,columnspan=2,sticky="w",pady=(0,8))
        for row,(field,label) in enumerate((("name","Provider Name"),("api_protocol","API Protocol"),("base_url","API Base URL")),1):
            self.add_field(form,row,field,label,existing[field],list(PROTOCOLS) if field=="api_protocol" else None)
        self.key=tk.StringVar();ttk.Label(form,text="API Key").grid(row=4,column=0,sticky="w",padx=6,pady=6)
        keyrow=ttk.Frame(form);keyrow.grid(row=4,column=1,sticky="ew",padx=6)
        self.key_entry=ttk.Entry(keyrow,textvariable=self.key,show="*");self.key_entry.pack(side="left",fill="x",expand=True)
        ttk.Button(keyrow,text="Show / Hide",command=lambda:self.key_entry.configure(show="" if self.key_entry.cget("show") else "*")).pack(side="right",padx=(6,0))
        Tooltip(self.key_entry,"Enter your bearer token. Leave blank to retain the key for this saved endpoint; never stored in SQLite.")
        self.add_field(form,5,"model","Model ID",existing["model"],[],editable=True)
        self.persist=tk.BooleanVar(value=False)
        ttk.Checkbutton(form,text="Remember API key and custom headers securely",variable=self.persist).grid(row=6,column=0,columnspan=2,sticky="w",padx=6,pady=5)
        ttk.Label(form,text="Windows Credential Manager when available; otherwise session only. No key is stored in SQLite.",style="Hint.TLabel",wraplength=800).grid(row=7,column=0,columnspan=2,sticky="w",padx=6)
        self.advanced_open=False
        self.toggle=ttk.Button(form,text="Show Advanced Settings",command=self.toggle_advanced)
        self.toggle.grid(row=8,column=0,columnspan=2,sticky="w",padx=6,pady=12)
        self.advanced=ttk.Frame(form);self.advanced.grid(row=9,column=0,columnspan=2,sticky="ew");self.advanced.grid_remove()
        advanced=[("model_catalog_url","Model Catalog URL",None),("timeout","Request Timeout (seconds)",None),
            ("temperature","Temperature",None),("send_temperature","Send Temperature",["False","True"]),
            ("max_output_tokens","Max Output Tokens",None),("token_parameter","Token Parameter",["omit","max_completion_tokens","max_tokens"]),
            ("response_format","Response Format",["prompt-only","json_object","json_schema"]),
            ("stream","Streaming (SSE)",["False","True"]),("retries","Model Catalog GET Retries",["0","1"])]
        for row,(name,label,choices) in enumerate(advanced):self.add_field(self.advanced,row,name,label,existing[name],choices)
        ttk.Button(self.advanced,text="Edit Custom HTTP Headers",command=self.edit_headers).grid(row=10,column=0,sticky="w",padx=6,pady=8)
        self.header_label=ttk.Label(self.advanced,text="",style="Hint.TLabel",wraplength=650);self.header_label.grid(row=10,column=1,sticky="w",padx=6)
        self.header_permission=tk.BooleanVar(value=existing["custom_headers_confirmed"])
        ttk.Checkbutton(self.advanced,text="The provider permits these custom headers and I authorize sending them to the shown endpoint",variable=self.header_permission).grid(row=11,column=0,columnspan=2,sticky="w",padx=6,pady=5)
        ttk.Label(self.advanced,text="Header values are protected like the API key. Do not copy client identity headers unless the provider explicitly permits your application.",style="Hint.TLabel",wraplength=800).grid(row=12,column=0,columnspan=2,sticky="w",padx=6,pady=4)
        ttk.Button(form,text="Reset saved settings and credentials",command=self.reset).grid(row=11,column=0,columnspan=2,sticky="w",padx=6,pady=12)
        storage = ttk.LabelFrame(form, text="Assessment Storage Location", padding=10)
        storage.grid(row=12, column=0, columnspan=2, sticky="ew", pady=(8, 14))
        self.storage_path = tk.StringVar()
        ttk.Entry(storage, textvariable=self.storage_path, state="readonly").pack(fill="x", pady=(0, 6))
        actions = ttk.Frame(storage)
        actions.pack(fill="x")
        ttk.Button(actions, text="Browse Folder", command=self.browse_storage).pack(side="left", padx=3)
        ttk.Button(actions, text="Open Assessment Folder", command=self.open_storage).pack(side="left", padx=3)
        ttk.Button(actions, text="Restore Default Location", command=self.restore_storage).pack(side="left", padx=3)
        ttk.Label(storage, text="New assessments use this folder. History also includes previous locations.",
                  style="Hint.TLabel", wraplength=690).pack(anchor="w", pady=(5, 0))
        capture_ai = ttk.LabelFrame(form, text="Capture Assessment AI", padding=10)
        capture_ai.grid(row=13,column=0,columnspan=2,sticky="ew",pady=(0,14))
        self.capture_ai_status = ttk.Label(capture_ai, style="Hint.TLabel", wraplength=690)
        self.capture_ai_status.pack(anchor="w")
        ttk.Button(capture_ai, text="Enable Saved Provider for This Session",
                   command=self.enable_capture_ai).pack(side="left",padx=(0,6),pady=(7,0))
        ttk.Button(capture_ai, text="Disable Capture AI",
                   command=self.disable_capture_ai).pack(side="left",pady=(7,0))
        ttk.Button(capture_ai, text="Enable Local Qwen QLoRA",
                   command=self.enable_local_qwen).pack(side="left",padx=(8,0),pady=(7,0))
        self.refresh()
        form.columnconfigure(1,weight=1);self.advanced.columnconfigure(1,weight=1)
        self.values["api_protocol"].trace_add("write",lambda *_:self.protocol_changed())
        self.protocol_changed();self.header_summary()
        self.status.set("Enter the basic fields, save, then test the selected model. Requests are made only after confirmation.")

    def refresh(self):
        try:
            self.storage_path.set(str(self.app.assessment_storage.location))
        except (OSError, ValueError) as exc:
            self.storage_path.set(f"Storage configuration unavailable · {exc}")
        self.capture_ai_label()

    def capture_ai_label(self):
        self.capture_ai_status.configure(text=(
            "Capture AI is enabled for this session."
            if is_configured() else "Capture AI is disabled. Assessments still save evidence and AI Input."
        ))

    def enable_capture_ai(self):
        if not self.editable():
            return
        try:
            saved = self.app.service.repository.provider_settings()
            key = read_key("configured-provider")
            if not saved or not key:
                raise ValueError("Save provider settings and a key before enabling Capture AI.")
            config = ProviderSettings(**saved)
            config.validate()
            analyzer = CaptureOpenAIAnalyzer(config, key, custom_headers=read_headers())
            if not text_dialog(self, "Enable Capture AI",
                               f"Provider · {config.name}\nModel · {config.model}\nEndpoint · {config.endpoint}\n\n"
                               "Start Assessment will send the reduced AI Input to this provider after saving. "
                               "Requests may incur charges.", confirm=True):
                return
            configure_analyzer(analyzer)
            self.app.settings_capture_analyzer = analyzer
            self.capture_ai_label()
        except Exception as exc:
            messagebox.showerror("Capture AI", str(exc), parent=self)

    def disable_capture_ai(self):
        if self.editable():
            reset_analyzer()
            self.app.settings_capture_analyzer = None
            self.capture_ai_label()

    def enable_local_qwen(self):
        if not self.editable():
            return
        try:
            analyzer = LocalQwenAnalyzer.from_environment()
            if not text_dialog(self, "Enable Local Qwen QLoRA",
                               f"Base model · {analyzer.base_model}\nLoRA adapter · {analyzer.adapter}\n"
                               f"Output limit · {analyzer.max_new_tokens} tokens\n\n"
                               "Analyze with AI will run inference locally through CUDA. No model request is sent to an API endpoint.",
                               confirm=True):
                return
            configure_analyzer(analyzer)
            self.app.settings_capture_analyzer = analyzer
            self.capture_ai_status.configure(text="Local Qwen QLoRA is enabled for this session.")
        except Exception as exc:
            messagebox.showerror("Local Qwen QLoRA", str(exc), parent=self)

    def clear_settings_capture_ai(self):
        if get_analyzer() is getattr(self.app, "settings_capture_analyzer", None):
            self.disable_capture_ai()

    def browse_storage(self):
        if not self.editable():
            return
        folder = filedialog.askdirectory(parent=self, title="Choose Assessment storage location")
        if folder:
            self.update_storage(lambda: self.app.assessment_storage.select(folder))

    def restore_storage(self):
        if self.editable():
            self.update_storage(self.app.assessment_storage.restore_default)

    def update_storage(self, change):
        try:
            location = change()
            self.storage_path.set(str(location))
            self.status.set("Assessment storage location saved.")
        except (OSError, ValueError) as exc:
            messagebox.showerror("Assessment storage", str(exc), parent=self)

    def open_storage(self):
        try:
            open_folder(prepare_root(self.app.assessment_storage.location))
        except (OSError, ValueError) as exc:
            messagebox.showerror("Assessment storage", str(exc), parent=self)

    def add_field(self,parent,row,name,label,value,choices=None,editable=False):
        ttk.Label(parent,text=label).grid(row=row,column=0,sticky="w",padx=6,pady=5)
        if name=="api_protocol":value=next(k for k,v in PROTOCOLS.items() if v==value)
        var=tk.StringVar(value=str(value));self.values[name]=var
        widget=ttk.Entry(parent,textvariable=var) if choices is None else ttk.Combobox(parent,textvariable=var,values=choices,state="normal" if editable else "readonly")
        widget.grid(row=row,column=1,sticky="ew",padx=6,pady=5);self.controls[name]=widget
        Tooltip(widget,HINTS.get(name,"Enable only when the provider/model supports this parameter."))

    def toggle_advanced(self):
        self.advanced_open=not self.advanced_open
        (self.advanced.grid if self.advanced_open else self.advanced.grid_remove)()
        self.toggle.configure(text="Hide Advanced Settings" if self.advanced_open else "Show Advanced Settings")

    def protocol_changed(self):
        responses=self.values["api_protocol"].get()=="Responses API"
        self.controls["token_parameter"].configure(state="disabled" if responses else "readonly")
        if responses:self.values["token_parameter"].set("omit")

    def header_summary(self):
        self.header_label.configure(text=", ".join(name+": ********" for name in self.headers) or "No custom headers")

    def config(self,require_model=True):
        values={k:v.get().strip() for k,v in self.values.items()}
        values["api_protocol"]=PROTOCOLS[values["api_protocol"]]
        for key in ("timeout","max_output_tokens","retries"):values[key]=int(values[key])
        values["temperature"]=float(values["temperature"])
        for key in ("stream","send_temperature"):values[key]=values[key]=="True"
        values.update(custom_header_names=list(self.headers),custom_headers_confirmed=self.header_permission.get())
        config=ProviderSettings(**values);config.validate(require_model=require_model)
        if self.headers and not config.custom_headers_confirmed:raise ValueError("Review Advanced Settings and confirm that the provider permits the custom headers.")
        return config

    def client(self,config):
        same_origin=origin(self.saved_base)==origin(config.base_url)
        key=self.key.get() or (read_key("configured-provider") if same_origin else None)
        if not key:raise ValueError("Enter the API key for this endpoint. Saved credentials are not reused on another origin.")
        return OpenAICompatible(config,key,custom_headers=self.headers)

    def save(self):
        if not self.editable():return
        try:
            config=self.config();self.client(config) if self.key.get() or read_key("configured-provider") else None
            if origin(config.base_url)!=origin(self.saved_base):delete_key("configured-provider");delete_key("configured-provider-headers")
            storage="Existing key retained"
            if self.key.get():storage=store_key("configured-provider",self.key.get(),self.persist.get());self.key.set("")
            header_storage=store_headers(self.headers,self.persist.get())
            self.app.service.repository.save_settings(asdict(config));self.saved_base=config.base_url
            self.clear_settings_capture_ai()
            self.status.set("Settings saved. Key: "+storage+". Headers: "+header_storage+".")
        except Exception as exc:messagebox.showerror("Settings",str(exc),parent=self)

    def request_confirm(self,config,title,endpoint):
        return text_dialog(self,title,f"Provider: {config.name}\nProtocol: {self.values['api_protocol'].get()}\nModel: {config.model or '(catalog only)'}\nEndpoint: {endpoint}\nCustom header names: {', '.join(self.headers) or 'None'}\nCredentials are masked and are not included in this preview.\n\nInference may incur provider charges. No inference retry or protocol fallback is automatic.",confirm=True)

    def test(self):
        if not self.editable():return
        try:
            config=self.config();client=self.client(config)
            if not self.request_confirm(config,"Confirm inference test",config.endpoint):return
            start=time.monotonic()
            def failed(exc):
                data=exc.diagnostics() if isinstance(exc,ProviderError) else {"message":str(exc)}
                data.update(provider=config.name,model=config.model,protocol=config.api_protocol,endpoint=config.endpoint,duration_seconds=round(time.monotonic()-start,3))
                detail_dialog(self,"Connection failed",[("Test result",[(k.replace("_"," ").title(),v) for k,v in data.items()])])
                self.status.set("Connection failed. See the specific error and suggested configuration field.")
            self.run(client.test_connection,lambda result:self.test_done(result),error=failed,stage="Testing selected model")
        except Exception as exc:messagebox.showerror("Connection settings",str(exc),parent=self)

    def test_done(self,result):
        detail_dialog(self,"Connection successful",[("Model inference test",[(k.replace("_"," ").title(),v) for k,v in result.items() if k!="usage"]),
            ("Important",[("Structured output","A text test does not confirm structured JSON support. Analysis validates that separately.")])])
        self.status.set("Connection successful. Text inference was validated; structured analysis still requires validation.")

    def fetch(self):
        if not self.editable():return
        try:
            config=self.config(require_model=False);client=self.client(config);endpoint=config.catalog_endpoint
            if not self.request_confirm(config,"Confirm model catalog request",endpoint):return
            def done(models):
                self.controls["model"].configure(values=models)
                self.status.set(f"Fetched {len(models)} models. Your current Model ID is unchanged; select a model or enter one manually. Inference permission is not confirmed.")
            self.run(lambda:client.fetch_models(endpoint),done,stage="Fetching model catalog")
        except Exception as exc:messagebox.showerror("Model catalog",str(exc),parent=self)

    def edit_headers(self):
        if not self.editable():return
        dialog=tk.Toplevel(self);dialog.title("Provider-permitted custom headers");dialog.geometry("650x430")
        table=tree(dialog,["Header Name","Protected Value"]);working=dict(self.headers)
        def render():
            table.delete(*table.get_children())
            for name in working:table.insert("","end",iid=name,values=(name,"********"))
        def add():
            name=simpledialog.askstring("Header name","Provider-permitted header name:",parent=dialog)
            if not name:return
            value=simpledialog.askstring("Protected header value","Value (stored like an API key):",show="*",parent=dialog)
            if not value:return
            try:validate_headers({**working,name:value});working[name]=value;render()
            except ValueError as exc:messagebox.showerror("Header",str(exc),parent=dialog)
        def remove():
            for name in table.selection():working.pop(name,None)
            render()
        def save():
            self.headers=working;self.headers_changed=True;self.header_permission.set(False);self.header_summary();dialog.destroy()
        bar=ttk.Frame(dialog);bar.pack(fill="x",padx=12,pady=10)
        for label,command in (("Add / Replace",add),("Remove",remove),("Use these headers",save)):ttk.Button(bar,text=label,command=command).pack(side="left",padx=4)
        render();dialog.transient(self.winfo_toplevel());dialog.grab_set()

    def import_config(self):
        if not self.editable():return
        path=filedialog.askopenfilename(parent=self,title="Select a TOML file explicitly",filetypes=[("TOML configuration","*.toml")])
        if not path:return
        try:
            config=read_config(path);ids=list(config["providers"])
            dialog=tk.Toplevel(self);dialog.title("Select provider to import");dialog.geometry("520x150")
            selection=tk.StringVar(value=config["selected"] if config["selected"] in ids else ids[0])
            ttk.Combobox(dialog,textvariable=selection,values=ids,state="readonly",width=48).pack(padx=12,pady=12)
            def choose():
                try:
                    imported=import_provider(config,selection.get())
                    preview="\n".join(f"{k}: {v}" for k,v in imported["preview"].items())
                    if text_dialog(dialog,"Masked configuration preview",preview,confirm=True):
                        for k,var in self.values.items():
                            value=imported["settings"][k]
                            var.set(next(label for label,p in PROTOCOLS.items() if p==value) if k=="api_protocol" else str(value))
                        self.key.set(imported["key"]);self.headers=imported["headers"];self.header_permission.set(False);self.header_summary()
                        self.status.set("Configuration imported into the form only. Review headers, save, then confirm a test request. Original file is unchanged.");dialog.destroy()
                except Exception:messagebox.showerror("Import configuration","Selected provider configuration is invalid; check its relevant fields locally. No request was sent.",parent=dialog)
            ttk.Button(dialog,text="Preview selected provider",command=choose).pack(pady=8)
            dialog.transient(self.winfo_toplevel());dialog.grab_set()
        except Exception as exc:messagebox.showerror("Import configuration",str(exc),parent=self)

    def reset(self):
        if self.editable() and messagebox.askyesno("Reset","Remove saved provider settings and the app's stored/session credentials?",parent=self):
            self.clear_settings_capture_ai()
            delete_key("configured-provider");delete_key("configured-provider-headers");self.app.service.repository.reset_provider_settings()
            defaults=asdict(ProviderSettings())
            for k,var in self.values.items():var.set("Chat Completions API" if k=="api_protocol" else str(defaults[k]))
            self.key.set("");self.headers={};self.header_permission.set(False);self.header_summary();self.status.set("Saved settings and credentials removed.")

    def diagnostics(self):
        detail_dialog(self,"Application Status",[("Available functions",[(k,"Available" if v else "Not installed / unavailable") for k,v in dependency_status().items()]),
            ("Storage",[("Database",str(self.app.service.repository.path)),("Optional tools","Never installed automatically; missing tools disable only their own function.")])])
