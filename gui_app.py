import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from secure_mail_lib import encrypt_armored, decrypt_armored
from stego_sign_lib import embed_signature, verify_signature, embed_text, extract_text

def read_file_bytes(path):
    with open(path, "rb") as f: return f.read()

def write_file_bytes(path, data: bytes):
    with open(path, "wb") as f: f.write(data)

# ---------- Secure Mail tab ----------
def do_encrypt_mail():
    subject = sm_subject.get().strip()
    sender = sm_from.get().strip()
    to = sm_to.get().strip()
    password = sm_password.get()
    body = sm_body.get("1.0", tk.END).encode()

    if not password:
        messagebox.showerror("Error", "Password required"); return
    try:
        armored = encrypt_armored(body, password, subject, sender, to)
        sm_output.delete("1.0", tk.END)
        sm_output.insert("1.0", armored)
        messagebox.showinfo("Done", "Encrypted. You can save the armored block.")
    except Exception as e:
        messagebox.showerror("Error", str(e))

def do_decrypt_mail():
    password = sm_password.get()
    armored = sm_output.get("1.0", tk.END).strip()
    if not (password and armored):
        messagebox.showerror("Error", "Need armored block and password")
        return
    try:
        pt, meta = decrypt_armored(armored, password)
        sm_body.delete("1.0", tk.END)
        sm_body.insert("1.0", pt.decode(errors="replace"))
        # Fill headers if empty
        if not sm_subject.get(): sm_subject.set(meta.get("subject", ""))
        if not sm_from.get(): sm_from.set(meta.get("from", ""))
        if not sm_to.get(): sm_to.set(meta.get("to", ""))
        messagebox.showinfo("Done", "Decrypted to the body area.")
    except Exception as e:
        messagebox.showerror("Error", str(e))

def do_load_plain_from_file():
    path = filedialog.askopenfilename()
    if not path: return
    try:
        data = read_file_bytes(path)
        sm_body.delete("1.0", tk.END)
        sm_body.insert("1.0", data.decode(errors="replace"))
    except Exception as e:
        messagebox.showerror("Error", str(e))

def do_save_armored_to_file():
    armored = sm_output.get("1.0", tk.END)
    if not armored.strip():
        messagebox.showerror("Error", "Nothing to save"); return
    path = filedialog.asksaveasfilename(defaultextension=".asc", filetypes=[("Armored", "*.asc"), ("Text", "*.txt"), ("All", "*.*")])
    if not path: return
    try:
        with open(path, "w", encoding="utf-8") as f: f.write(armored)
        messagebox.showinfo("Saved", f"Saved to {path}")
    except Exception as e:
        messagebox.showerror("Error", str(e))

# ---------- Stego tab ----------
def do_embed_signature():
    cover = stego_cover_path.get().strip()
    target = stego_target_path.get().strip()
    password = stego_password.get()
    if not (cover and target and password):
        messagebox.showerror("Error", "Cover PNG, target file, and password are required"); return
    out = filedialog.asksaveasfilename(defaultextension=".png", filetypes=[("PNG", "*.png")], title="Save stego PNG as")
    if not out: return
    try:
        embed_signature(cover, target, password, out)
        messagebox.showinfo("Done", f"Embedded signature into:\n{out}")
    except Exception as e:
        messagebox.showerror("Error", str(e))

def do_verify_signature():
    stego = filedialog.askopenfilename(filetypes=[("PNG", "*.png")], title="Open stego PNG")
    if not stego: return
    target = stego_target_path.get().strip()
    password = stego_password.get()
    if not (target and password):
        messagebox.showerror("Error", "Target file and password are required"); return
    try:
        ok = verify_signature(stego, target, password)
        messagebox.showinfo("Verification", "OK ✅ (matches)" if ok else "FAILED ❌ (does not match)")
    except Exception as e:
        messagebox.showerror("Error", str(e))

def do_embed_letter():
    cover = stego_cover_path.get().strip()
    password = stego_password.get()
    if not (cover and password):
        messagebox.showerror("Error", "Cover PNG and password are required"); return
    # get letter text (from text box or load from file)
    letter = stego_letter.get("1.0", tk.END).encode()
    if not letter.strip():
        # offer to load from file
        path = filedialog.askopenfilename(title="Choose letter file to embed")
        if not path: return
        letter = read_file_bytes(path)
    out = filedialog.asksaveasfilename(defaultextension=".png", filetypes=[("PNG", "*.png")], title="Save stego PNG as")
    if not out: return
    try:
        embed_text(cover, letter, password, out)
        messagebox.showinfo("Done", f"Embedded encrypted letter into:\n{out}")
    except Exception as e:
        messagebox.showerror("Error", str(e))

def do_extract_letter():
    password = stego_password.get()
    if not password:
        messagebox.showerror("Error", "Password required"); return
    stego = filedialog.askopenfilename(filetypes=[("PNG", "*.png")], title="Open stego PNG")
    if not stego: return
    try:
        pt = extract_text(stego, password)
        stego_letter.delete("1.0", tk.END)
        stego_letter.insert("1.0", pt.decode(errors="replace"))
        messagebox.showinfo("Done", "Extracted + decrypted letter into the text box.")
    except Exception as e:
        messagebox.showerror("Error", str(e))

# ---------- UI ----------
root = tk.Tk()
root.title("SecureMail + Stego")
root.geometry("900x650")

nb = ttk.Notebook(root)
frm_mail = ttk.Frame(nb); frm_stego = ttk.Frame(nb)
nb.add(frm_mail, text="Secure Mail")
nb.add(frm_stego, text="Steganography")
nb.pack(expand=True, fill="both")

# Secure Mail layout
pad = {"padx": 6, "pady": 6}
row = 0
sm_subject = tk.StringVar(); sm_from = tk.StringVar(); sm_to = tk.StringVar(); sm_password = tk.StringVar()

ttk.Label(frm_mail, text="Subject").grid(row=row, column=0, sticky="w", **pad)
ttk.Entry(frm_mail, textvariable=sm_subject, width=60).grid(row=row, column=1, columnspan=3, sticky="we", **pad); row+=1

ttk.Label(frm_mail, text="From").grid(row=row, column=0, sticky="w", **pad)
ttk.Entry(frm_mail, textvariable=sm_from, width=60).grid(row=row, column=1, sticky="we", **pad)

ttk.Label(frm_mail, text="To").grid(row=row, column=2, sticky="w", **pad)
ttk.Entry(frm_mail, textvariable=sm_to, width=60).grid(row=row, column=3, sticky="we", **pad); row+=1

# Password row
ttk.Label(frm_mail, text="Password").grid(row=row, column=0, sticky="w", **pad)
ttk.Entry(frm_mail, textvariable=sm_password, show="*", width=40).grid(row=row, column=1, sticky="w", **pad)

row += 1  

# Create a frame to hold both buttons in one row
btn_frame = ttk.Frame(frm_mail)
btn_frame.grid(row=row, column=1, sticky="w", **pad)  # align under entry

# Buttons inside the frame (side by side)
ttk.Button(btn_frame, text="Load Plaintext", command=do_load_plain_from_file, width=20).pack(side="left", padx=5)
ttk.Button(btn_frame, text="Load Armoredtext", command=do_load_plain_from_file, width=20).pack(side="left", padx=5)

row += 1  
ttk.Label(frm_mail, text="Plaintext/Amoredtext").grid(row=row, column=0, sticky="nw", **pad)
sm_body = tk.Text(frm_mail, height=10, width=80)
sm_body.grid(row=row, column=1, columnspan=3, sticky="nsew", **pad); row+=1

btn_bar = ttk.Frame(frm_mail)
ttk.Button(btn_bar, text="Encrypt → Armor", command=do_encrypt_mail).pack(side="left", padx=4)
ttk.Button(btn_bar, text="Decrypt → Plaintext", command=do_decrypt_mail).pack(side="left", padx=4)
ttk.Button(btn_bar, text="Save Armored to File", command=do_save_armored_to_file).pack(side="left", padx=4)
btn_bar.grid(row=row, column=1, columnspan=3, sticky="w", **pad); row+=1

ttk.Label(frm_mail, text="Armored Block").grid(row=row, column=0, sticky="nw", **pad)
sm_output = tk.Text(frm_mail, height=10, width=80)
sm_output.grid(row=row, column=1, columnspan=3, sticky="nsew", **pad); row+=1

for c in range(4):
    frm_mail.grid_columnconfigure(c, weight=1)
frm_mail.grid_rowconfigure(6, weight=1)
frm_mail.grid_rowconfigure(3, weight=1)

# Stego layout
row = 0
stego_cover_path = tk.StringVar(); stego_target_path = tk.StringVar(); stego_password = tk.StringVar()

ttk.Label(frm_stego, text="Cover PNG").grid(row=row, column=0, sticky="w", **pad)
ttk.Entry(frm_stego, textvariable=stego_cover_path).grid(row=row, column=1, sticky="we", **pad)
ttk.Button(frm_stego, text="Browse", command=lambda: stego_cover_path.set(filedialog.askopenfilename(filetypes=[("PNG","*.png")]))).grid(row=row, column=2, **pad); row+=1

ttk.Label(frm_stego, text="Target File (for signature)").grid(row=row, column=0, sticky="w", **pad)
ttk.Entry(frm_stego, textvariable=stego_target_path).grid(row=row, column=1, sticky="we", **pad)
ttk.Button(frm_stego, text="Browse", command=lambda: stego_target_path.set(filedialog.askopenfilename())).grid(row=row, column=2, **pad); row+=1

ttk.Label(frm_stego, text="Password").grid(row=row, column=0, sticky="w", **pad)
ttk.Entry(frm_stego, textvariable=stego_password, show="*").grid(row=row, column=1, sticky="we", **pad)
row+=1

btn_row1 = ttk.Frame(frm_stego)
ttk.Button(btn_row1, text="Embed Signature → PNG", command=do_embed_signature).pack(side="left", padx=4)
ttk.Button(btn_row1, text="Verify Signature from PNG", command=do_verify_signature).pack(side="left", padx=4)
btn_row1.grid(row=row, column=1, columnspan=2, sticky="w", **pad); row+=1

ttk.Label(frm_stego, text="Letter (for embed/extract)").grid(row=row, column=0, sticky="nw", **pad)
stego_letter = tk.Text(frm_stego, height=10)
stego_letter.grid(row=row, column=1, columnspan=2, sticky="nsew", **pad); row+=1

btn_row2 = ttk.Frame(frm_stego)
ttk.Button(btn_row2, text="Embed Letter → PNG", command=do_embed_letter).pack(side="left", padx=4)
ttk.Button(btn_row2, text="Extract Letter from PNG", command=do_extract_letter).pack(side="left", padx=4)
btn_row2.grid(row=row, column=1, columnspan=2, sticky="w", **pad); row+=1

for c in range(3):
    frm_stego.grid_columnconfigure(c, weight=1)
frm_stego.grid_rowconfigure(4, weight=1)

root.mainloop()

