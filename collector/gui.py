"""Tk widgets stay on the main thread; capture parsing/export run in workers."""
import json
from pathlib import Path
import queue
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from .reader import PcapReader
from .pipeline import Assessment, anonymize, export

class App:
    def __init__(self,root):
        self.root=root; self.assessment=None; self.data=None; self.busy=False; self.closing=False
        self.events=queue.Queue(); self.cancel=threading.Event(); self.last_error=None; self.last_output=None
        root.title('Wi-Fi Evidence Collector — Import Capture'); root.geometry('1150x760')
        self.status=tk.StringVar(value='Import a PCAP or PCAPNG file to begin.')
        self.output=tk.StringVar(value=str(Path('output').resolve()))
        self.authorized=tk.BooleanVar(value=False); self.mask=tk.BooleanVar(value=True)
        bar=ttk.Frame(root,padding=8); bar.pack(fill='x')
        self.import_button=ttk.Button(bar,text='Import Capture',command=self.choose_capture); self.import_button.pack(side='left')
        ttk.Button(bar,text='Cancel Processing',command=self.cancel.set).pack(side='left',padx=6)
        self.export_button=ttk.Button(bar,text='Export AI Input',command=self.export_selected); self.export_button.pack(side='left')
        ttk.Checkbutton(bar,text='Anonymize for sharing',variable=self.mask).pack(side='left',padx=8)
        ttk.Checkbutton(root,text='I am authorized to assess the selected AP',variable=self.authorized).pack(anchor='w',padx=8)
        folder=ttk.Frame(root,padding=8); folder.pack(fill='x')
        ttk.Label(folder,text='Output Folder').pack(side='left'); ttk.Entry(folder,textvariable=self.output).pack(side='left',fill='x',expand=True,padx=8)
        ttk.Button(folder,text='Browse',command=self.choose_output).pack(side='left')
        self.networks=self.table(root,('SSID','BSSID','Channel','Band','RSSI dBm','Advertisements'),height=7)
        self.networks.bind('<<TreeviewSelect>>',self.select_ap)
        self.networks.bind('<Button-1>',lambda event:'break' if self.busy else None)
        self.networks.bind('<KeyPress>',lambda event:'break' if self.busy else None)
        book=ttk.Notebook(root); book.pack(fill='both',expand=True,padx=8,pady=8)
        self.tables={}
        for name,cols in [('Frame Statistics',('Scope','Metric','Count')),('Security Features',('Variant','Feature','Status','Value')),
                          ('Evidence Details',('Reference','Source','Frames','First time','Last time')),('Missing and Conflicts',('Kind','Field','Details'))]:
            frame=ttk.Frame(book); book.add(frame,text=name); self.tables[name]=self.table(frame,cols,height=10)
        self.progress=ttk.Progressbar(root,mode='indeterminate'); self.progress.pack(fill='x',padx=8)
        ttk.Label(root,textvariable=self.status,wraplength=1100,padding=8).pack(fill='x')
        root.protocol('WM_DELETE_WINDOW',self.close); root.after(50,self.poll)

    def table(self,parent,columns,height):
        frame=ttk.Frame(parent); frame.pack(fill='both',expand=True,padx=8)
        tree=ttk.Treeview(frame,columns=columns,show='headings',height=height,selectmode='browse')
        for col in columns: tree.heading(col,text=col); tree.column(col,width=150,minwidth=65)
        y=ttk.Scrollbar(frame,orient='vertical',command=tree.yview); y.pack(side='right',fill='y')
        x=ttk.Scrollbar(frame,orient='horizontal',command=tree.xview); x.pack(side='bottom',fill='x')
        tree.configure(yscrollcommand=y.set,xscrollcommand=x.set); tree.pack(fill='both',expand=True)
        return tree

    def job(self,work,done):
        if self.busy: return
        self.busy=True; self.cancel.clear(); self.last_error=None; self.progress.start()
        self.import_button.state(['disabled']); self.export_button.state(['disabled'])
        def run():
            try: self.events.put((done,work(),None))
            except Exception as e: self.events.put((done,None,e))
        threading.Thread(target=run,daemon=True).start()

    def poll(self):
        try:
            done,value,error=self.events.get_nowait(); self.busy=False; self.progress.stop()
            self.import_button.state(['!disabled']); self.export_button.state(['!disabled'])
            if error:
                self.last_error=str(error); self.status.set(str(error))
                if not self.closing and not isinstance(error,InterruptedError): messagebox.showerror('Processing Error',str(error))
            elif not self.closing: done(value)
        except queue.Empty: pass
        if self.closing and not self.busy: self.root.destroy(); return
        self.root.after(50,self.poll)

    def choose_output(self):
        path=filedialog.askdirectory()
        if path: self.output.set(path)

    def choose_capture(self):
        path=filedialog.askopenfilename(filetypes=[('Capture files','*.pcap *.pcapng'),('All files','*.*')])
        if path: self.import_path(path)

    def import_path(self,path):
        if self.busy: return
        self.data=None; self.assessment=None; self.authorized.set(False)
        for tree in [self.networks,*self.tables.values()]: tree.delete(*tree.get_children())
        self.status.set('Reading capture metadata…')
        def work():
            reader=PcapReader(); return Assessment(reader.read(path,self.cancel),path,reader)
        def done(assessment):
            self.assessment=assessment
            for ap in assessment.access_points():
                self.networks.insert('', 'end',iid=ap['bssid'],values=(ap['ssid']['value'] or '['+ap['ssid']['status']+']',ap['bssid'],ap['channel'],ap['band'],ap['rssi_dbm'],ap['advertisement_count']))
            self.show_stats('Whole capture (local view)',assessment.stats)
            self.status.set(f"Loaded {assessment.stats['total_frames']} frames. Select one AP; export includes only that BSSID.")
        self.job(work,done)

    def show_stats(self,scope,stats):
        tree=self.tables['Frame Statistics']; tree.delete(*tree.get_children())
        for key,value in stats.items():
            if isinstance(value,dict):
                for sub,count in value.items(): tree.insert('','end',values=(scope,key+' / '+sub,count))
            else: tree.insert('','end',values=(scope,key,value))

    def select_ap(self,event=None):
        if self.busy or not self.assessment or not self.networks.selection(): return
        self.authorized.set(False)
        target=self.networks.selection()[0]; self.status.set('Aggregating target evidence…')
        self.job(lambda:self.assessment.build(target),self.show_data)

    def show_data(self,data):
        self.data=data
        for name,tree in self.tables.items(): tree.delete(*tree.get_children())
        self.show_stats('Selected AP',data['frame_statistics']['target_bssid'])
        for variant in data['advertised_security']:
            for key,item in {**variant['features'],**variant['wireless_capabilities']}.items():
                self.tables['Security Features'].insert('','end',values=(variant['id'],key,item['status'],json.dumps(item['value'],ensure_ascii=False)))
        for ref in data['evidence_references']:
            self.tables['Evidence Details'].insert('','end',values=(ref['id'],ref['source_id'],str(ref['frame_ranges']),ref['first_epoch'],ref['last_epoch']))
        for kind,key in [('Missing','missing_information'),('Conflict','conflicting_evidence')]:
            for item in data[key]: self.tables['Missing and Conflicts'].insert('','end',values=(kind,item['field'],item.get('reason',str(item.get('variant_refs')))))
        self.status.set(f"Target ready: {len(data['advertised_security'])} distinct advertisement variants. Confirm authorization and export.")

    def export_selected(self):
        if self.busy: return
        if not self.data or not self.authorized.get() or self.networks.selection()!=(self.data['target_network']['bssid'],):
            messagebox.showerror('Export Error','Select an AP and confirm assessment permission.'); return
        data=anonymize(self.data) if self.mask.get() else self.data
        folder=self.output.get()
        def done(path):
            self.last_output=path; self.status.set('Exported: '+str(path/'ai_input.json'))
        self.job(lambda:export(data,folder),done)

    def close(self):
        self.closing=True; self.cancel.set()
        if not self.busy: self.root.destroy()

def main():
    root=tk.Tk(); App(root); root.mainloop()
