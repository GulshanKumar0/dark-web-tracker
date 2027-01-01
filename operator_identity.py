"""Local operator display name, independent of API credentials and GitHub identity."""
import json
import os
from pathlib import Path
import unicodedata

def clean_name(name):
    if not isinstance(name,str): raise ValueError("Enter a name.")
    name=" ".join(name.strip().split())
    if not 1<=len(name)<=60 or any(unicodedata.category(c).startswith("C") for c in name):
        raise ValueError("Enter a display name of up to 60 characters.")
    return name

def read_name(base):
    try: return clean_name(json.loads((Path(base)/"operator.json").read_text(encoding="utf-8"))["name"])
    except (OSError,ValueError,KeyError,TypeError): return "Local operator"

def save_name(base,name):
    name=clean_name(name)
    p=Path(base)/"operator.json";tmp=p.with_suffix(".tmp")
    tmp.write_text(json.dumps({"name":name},ensure_ascii=False),encoding="utf-8")
    os.replace(tmp,p)
    return name

def welcome(base):
    import tkinter as tk
    from tkinter import messagebox
    root=tk.Tk();root.title("India Cyber Watch — Welcome");root.configure(bg="#0b1422")
    root.resizable(False,False)
    width,height=470,350
    root.geometry(f"{width}x{height}+{max(0,(root.winfo_screenwidth()-width)//2)}+{max(0,(root.winfo_screenheight()-height)//2)}")
    root.attributes("-topmost",True)
    result=[None]
    canvas=tk.Canvas(root,width=width,height=130,bg="#0b1422",highlightthickness=0)
    canvas.pack()
    canvas.create_oval(185,12,285,112,fill="#12383e",outline="#275a61",width=2)
    canvas.create_text(235,61,text="IC",fill="#8ef5df",font=("Segoe UI",28,"bold"))
    title=tk.Label(root,text="India Cyber Watch",bg="#0b1422",fg="#e6eef9",font=("Segoe UI",20,"bold"));title.pack()
    subtitle=tk.Label(root,text="Enter your display name",bg="#0b1422",fg="#a2b7cd",font=("Segoe UI",10));subtitle.pack(pady=(5,12))
    current=read_name(base)
    entry=tk.Entry(root,font=("Segoe UI",14),bg="#162739",fg="#e6eef9",insertbackground="#e6eef9",relief="flat",width=29)
    entry.pack(ipady=7);entry.insert(0,"" if current=="Local operator" else current);entry.focus_set()
    def proceed(event=None):
        try: name=save_name(base,entry.get())
        except (OSError,ValueError) as e: messagebox.showerror("India Cyber Watch","Enter a valid local display name.",parent=root);return
        result[0]=name
        entry.destroy();button.destroy();title.configure(text="Welcome, "+name[:32]);subtitle.configure(text="Your intelligence workspace is ready.")
        root.unbind("<Return>")
        def animate(frame=0):
            if frame>=18:root.destroy();return
            r=48+frame
            canvas.delete("pulse")
            canvas.create_oval(235-r,61-r,235+r,61+r,outline=("#55d7c0" if frame<8 else "#2b6f71"),width=2,tags="pulse")
            root.after(70,lambda:animate(frame+1))
        animate()
    button=tk.Button(root,text="Continue  →",command=proceed,bg="#61e2c8",fg="#0b2730",activebackground="#88f5db",font=("Segoe UI",11,"bold"),relief="flat",padx=34,pady=9);button.pack(pady=17)
    root.bind("<Return>",proceed);root.protocol("WM_DELETE_WINDOW",root.destroy)
    root.mainloop()
    return result[0]
