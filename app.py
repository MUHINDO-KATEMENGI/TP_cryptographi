import tkinter as tk
from tkinter import messagebox, simpledialog
import sqlite3
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend
import os

# --- Base de données ---
DB_NAME = "chiffrement.db"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            ciphertext TEXT NOT NULL,
            FOREIGN KEY(username) REFERENCES users(username)
        )
    """)
    conn.commit()
    conn.close()
    return generate_key()  # clé pour cette session

# --- AES chiffrement ---
def generate_key():
    return os.urandom(32)

def encrypt(message, key):
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    padded_message = padder.update(message.encode()) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_message) + encryptor.finalize()
    return iv + ciphertext

def decrypt(ciphertext, key):
    iv = ciphertext[:16]
    actual_ciphertext = ciphertext[16:]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_message = decryptor.update(actual_ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    message = unpadder.update(padded_message) + unpadder.finalize()
    return message.decode()

# --- Gestion base de données ---
def save_message(username, ciphertext):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("INSERT INTO messages (username, ciphertext) VALUES (?, ?)", (username, ciphertext.hex()))
    conn.commit()
    conn.close()

def list_messages(username):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id, ciphertext FROM messages WHERE username=?", (username,))
    rows = cursor.fetchall()
    conn.close()
    return rows

def user_exists(username):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT 1 FROM users WHERE username=?", (username,))
    exists = cursor.fetchone() is not None
    conn.close()
    return exists

def create_user(username, password):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, password))
    conn.commit()
    conn.close()

# --- GUI ---
class ChiffrementApp:
    def __init__(self, master):
        self.master = master
        self.master.title("Logiciel de chiffrement symétrique")
        self.username = None
        self.key = init_db()  # initialise la base et récupère la clé pour les messages existants
        self.login_screen()

    def login_screen(self):
        self.clear_frame()
        tk.Label(self.master, text="Login", font=("Arial", 16)).pack(pady=10)
        tk.Label(self.master, text="Nom d'utilisateur").pack()
        self.username_entry = tk.Entry(self.master)
        self.username_entry.pack()
        tk.Label(self.master, text="Mot de passe").pack()
        self.password_entry = tk.Entry(self.master, show="*")
        self.password_entry.pack()
        tk.Button(self.master, text="Se connecter", command=self.login).pack(pady=10)

    def login(self):
        username = self.username_entry.get()
        password = self.password_entry.get()
        if not username:
            messagebox.showerror("Erreur", "Veuillez entrer un nom d'utilisateur")
            return
        if user_exists(username):
            conn = sqlite3.connect(DB_NAME)
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM users WHERE username=? AND password=?", (username, password))
            user = cursor.fetchone()
            conn.close()
            if user:
                self.username = username
                messagebox.showinfo("Succès", "Connexion réussie !")
                self.main_screen()
            else:
                messagebox.showerror("Erreur", "Nom d'utilisateur ou mot de passe incorrect")
        else:
            if not password:
                messagebox.showerror("Erreur", "Veuillez entrer un mot de passe pour la première connexion")
                return
            confirm = simpledialog.askstring("Confirmation", "Confirmez le mot de passe :", show="*")
            if confirm is None:
                return
            if confirm != password:
                messagebox.showerror("Erreur", "Les mots de passe ne correspondent pas")
                return
            create_user(username, password)
            self.username = username
            messagebox.showinfo("Succès", "Compte créé et connexion réussie !")
            self.main_screen()

    def main_screen(self):
        self.clear_frame()
        tk.Label(self.master, text=f"Bienvenue {self.username}", font=("Arial", 14)).pack(pady=10)
        tk.Button(self.master, text="Chiffrer un message", command=self.encrypt_message).pack(fill="x", padx=20, pady=5)
        tk.Button(self.master, text="Déchiffrer un message", command=self.decrypt_message).pack(fill="x", padx=20, pady=5)
        tk.Button(self.master, text="Voir mes messages", command=self.view_messages).pack(fill="x", padx=20, pady=5)
        tk.Button(self.master, text="Quitter", command=self.master.quit).pack(fill="x", padx=20, pady=5)

    def encrypt_message(self):
        msg = simpledialog.askstring("Chiffrement", "Entrez le message à chiffrer :")
        if msg:
            ciphertext = encrypt(msg, self.key)
            save_message(self.username, ciphertext)
            messagebox.showinfo("Succès", f"Message chiffré et sauvegardé : {ciphertext.hex()}")

    def decrypt_message(self):
        msgs = list_messages(self.username)
        if not msgs:
            messagebox.showinfo("Info", "Aucun message disponible")
            return
        ids = [str(mid) for mid, _ in msgs]
        mid_choice = simpledialog.askstring("Déchiffrement", f"Entrez l'ID du message à déchiffrer {ids} :")
        if mid_choice and mid_choice.isdigit():
            mid_choice = int(mid_choice)
            ctext_hex = [ct for mid, ct in msgs if mid == mid_choice]
            if ctext_hex:
                try:
                    decrypted = decrypt(bytes.fromhex(ctext_hex[0]), self.key)
                    messagebox.showinfo("Message déchiffré", decrypted)
                except Exception as e:
                    messagebox.showerror("Erreur", f"Erreur lors du déchiffrement : {e}")
            else:
                messagebox.showerror("Erreur", "ID invalide")
        else:
            messagebox.showerror("Erreur", "Entrée invalide")

    def view_messages(self):
        msgs = list_messages(self.username)
        if not msgs:
            messagebox.showinfo("Info", "Aucun message disponible")
            return
        preview = "\n".join([f"ID {mid}: {ct[:32]}..." for mid, ct in msgs])
        messagebox.showinfo("Mes messages", preview)

    def clear_frame(self):
        for widget in self.master.winfo_children():
            widget.destroy()

# --- Exécution ---
if __name__ == "__main__":
    root = tk.Tk()
    app = ChiffrementApp(root)
    root.mainloop()
