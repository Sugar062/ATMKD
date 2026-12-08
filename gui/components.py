"""Small reusable Tk/ttk controls and queue-driven page jobs."""
from __future__ import annotations
import tkinter as tk
from tkinter import ttk, messagebox
from gui.workers import Worker


class Tooltip:
    def __init__(self, widget, text):
        self.widget,self.text,self.popup=widget,text,None
        widget.bind("<Enter>",self.show,add="+")
        widget.bind("<Leave>",self.hide,add="+")
        widget.bind("<Destroy>",self.hide,add="+")
    def show(self,event=None):
        if self.popup:return
        self.popup=tk.Toplevel(self.widget);self.popup.wm_overrideredirect(True)
        self.popup.geometry(f"+{self.widget.winfo_rootx()+10}+{self.widget.winfo_rooty()+24}")
        ttk.Label(self.popup,text=self.text,wraplength=380,padding=8,style="Hint.TLabel").pack()
    def hide(self,event=None):
        if self.popup:self.popup.destroy();self.popup=None


def tree(parent, columns, widths=None, selectmode="browse"):
    frame=ttk.Frame(parent);frame.pack(fill="both",expand=True,padx=12,pady=6)
    widget=ttk.Treeview(frame,columns=columns,show="headings",selectmode=selectmode)
    for i,col in enumerate(columns):
        widget.heading(col,text=col);widget.column(col,width=widths[i] if widths else 140,minwidth=65)
    y=ttk.Scrollbar(frame,orient="vertical",command=widget.yview);x=ttk.Scrollbar(frame,orient="horizontal",command=widget.xview)
    widget.configure(yscrollcommand=y.set,xscrollcommand=x.set)
    widget.grid(row=0,column=0,sticky="nsew");y.grid(row=0,column=1,sticky="ns");x.grid(row=1,column=0,sticky="ew")
    frame.rowconfigure(0,weight=1);frame.columnconfigure(0,weight=1)
    for tag,color in {"risk":"#A62932","positive":"#27643D","review":"#966018","unknown":"#64748B"}.items():widget.tag_configure(tag,foreground=color)
    return widget


class DocumentView(ttk.Frame):
    """Readable rich text with headings, paragraphs and scrolling; no JSON by default."""
    def __init__(self,parent,**kwargs):
        super().__init__(parent)
        self.text=tk.Text(self,wrap="word",borderwidth=0,padx=20,pady=16,font=("Segoe UI",10),background="#FFFFFF",foreground="#243247",**kwargs)
        scroll=ttk.Scrollbar(self,command=self.text.yview);self.text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right",fill="y");self.text.pack(fill="both",expand=True)
        for tag,opts in {"title":{"font":("Segoe UI",18,"bold"),"spacing3":12},
            "heading":{"font":("Segoe UI",12,"bold"),"spacing1":12,"spacing3":6},
            "risk":{"foreground":"#A62932"},"positive":{"foreground":"#27643D"},"review":{"foreground":"#966018"},
            "muted":{"foreground":"#64748B"},"body":{"spacing3":8}}.items():self.text.tag_configure(tag,**opts)
        self.text.configure(state="disabled")
    def set(self,parts):
        self.text.configure(state="normal");self.text.delete("1.0","end")
        for text,tag in parts:self.text.insert("end",text+"\n",tag)
        self.text.configure(state="disabled");self.text.yview_moveto(0)


def text_dialog(parent,title,text,confirm=False):
    dialog=tk.Toplevel(parent);dialog.title(title);dialog.geometry("920x650");dialog.minsize(640,420)
    view=DocumentView(dialog);view.pack(fill="both",expand=True,padx=12,pady=12)
    view.set([(text,"body")])
    chosen=[]
    if confirm:
        def accept():chosen.append(True);dialog.destroy()
        ttk.Button(dialog,text="Confirm",command=accept).pack(side="left",padx=12,pady=10)
        ttk.Button(dialog,text="Cancel",command=dialog.destroy).pack(side="right",padx=12,pady=10)
        dialog.transient(parent.winfo_toplevel());dialog.grab_set();parent.wait_window(dialog)
        return bool(chosen)
    ttk.Button(dialog,text="Close",command=dialog.destroy).pack(pady=10)
    return dialog


def detail_dialog(parent,title,groups,raw=None):
    dialog=tk.Toplevel(parent);dialog.title(title);dialog.geometry("900x650");dialog.minsize(650,420)
    view=DocumentView(dialog);view.pack(fill="both",expand=True,padx=12,pady=10)
    parts=[]
    for label,rows in groups:
        parts.append((label,"heading"))
        parts.extend((f"{name}: {value}","body") for name,value in rows)
    view.set(parts)
    if raw:
        import json
        ttk.Button(dialog,text="View Raw Data (technical)",command=lambda:text_dialog(dialog,"Raw technical data",json.dumps(raw,indent=2,ensure_ascii=False))).pack(side="left",padx=12,pady=8)
    ttk.Button(dialog,text="Close",command=dialog.destroy).pack(side="right",padx=12,pady=8)
    return dialog


class Page(ttk.Frame):
    def __init__(self,parent,app,title):
        super().__init__(parent,padding=(6,6));self.app=app;self.worker=Worker(self)
        ttk.Label(self,text=title,style="Title.TLabel").pack(anchor="w",padx=14,pady=(12,8))
        self.bar=ttk.Frame(self);self.bar.pack(fill="x",padx=10)
        self.status=tk.StringVar(value="Ready")
        self.status_label=ttk.Label(self,textvariable=self.status,wraplength=920,style="Hint.TLabel")
        self.status_label.pack(anchor="w",padx=12,pady=7)
        self.progress=ttk.Progressbar(self,mode="indeterminate")
    def button(self,text,command):
        w=ttk.Button(self.bar,text=text,command=command,style="Accent.TButton" if text in {"Analyze Network","Scan Networks","Save Settings","Export Report"} else "TButton");w.pack(side="left",padx=3,pady=3);return w
    def editable(self):
        if self.app.job_owner:
            messagebox.showinfo("Working","Wait for the current operation to finish.",parent=self);return False
        return True
    def run(self,call,done,error=None,stage="Working"):
        if not self.editable():return False
        self.app.job_owner=self
        buttons=[w for w in self.bar.winfo_children() if isinstance(w,ttk.Button)]
        for button in buttons:button.state(["disabled"])
        self.status.set(stage);self.progress.pack(after=self.status_label,fill="x",padx=12,pady=(0,4));self.progress.start(14)
        def finish():
            self.progress.stop();self.progress.pack_forget();self.app.job_owner=None
            for button in buttons:button.state(["!disabled"])
        def success(value):
            finish()
            try:done(value)
            except Exception as exc:self.status.set("Could not display results.");messagebox.showerror("Display error",str(exc),parent=self)
        def failure(exc):
            finish();self.status.set(str(exc))
            if error:error(exc)
            else:messagebox.showerror("Operation failed",str(exc),parent=self)
        self.worker.start(call,success,failure,progress=self.status.set);return True
    def change_snapshot(self,snapshot):
        self.app.snapshot=snapshot;self.app.result=self.app.ai_analysis=None
