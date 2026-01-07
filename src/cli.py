import sys
import getpass
import time
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt, Confirm, IntPrompt

from src.crypto import CryptoManager
from src.db import DatabaseManager
from src.utils import generate_password

console = Console()

class PasswordManagerApp:
    def __init__(self):
        self.crypto = CryptoManager()
        self.db = DatabaseManager()
        self.key = None # The derived key after login

    def clear_screen(self):
        console.clear()

    def start(self):
        self.clear_screen()
        console.print(Panel.fit("[bold cyan]Secure Password Manager[/bold cyan]", subtitle="v1.0"))

        if not self.db.is_initialized():
            self.setup_master_password()
        else:
            self.login()

        self.main_menu()

    def setup_master_password(self):
        console.print("[yellow]No existing vault found. Setup a Master Password.[/yellow]")
        while True:
            pwd1 = getpass.getpass("Enter Master Password: ")
            if len(pwd1) < 8:
                console.print("[red]Password too short. Minimum 8 characters.[/red]")
                continue
            pwd2 = getpass.getpass("Confirm Master Password: ")
            if pwd1 != pwd2:
                console.print("[red]Passwords do not match.[/red]")
                continue
            
            console.print("[blue]Deriving cryptographic keys (Argon2id)... please wait...[/blue]")
            salt = self.crypto.generate_salt()
            key = self.crypto.derive_key(pwd1, salt)
            verifier = self.crypto.hash_verifier(key)
            
            self.db.save_master_record(salt, verifier)
            self.key = key
            console.print("[green]Vault initialized successfully![/green]")
            time.sleep(1)
            break

    def login(self):
        salt, stored_verifier = self.db.get_master_record()
        attempts = 0
        while attempts < 3:
            pwd = getpass.getpass("Enter Master Password: ")
            console.print("[blue]Verifying...[/blue]")
            key = self.crypto.derive_key(pwd, salt)
            computed_verifier = self.crypto.hash_verifier(key)
            
            # Constant time comparison for the verifier hash (sha256 digest)
            if secrets.compare_digest(computed_verifier, stored_verifier):
                self.key = key
                console.print("[green]Login successful.[/green]")
                time.sleep(0.5)
                return
            else:
                attempts += 1
                console.print(f"[bold red]Invalid password. Attempt {attempts}/3[/bold red]")
        
        console.print("[bold red]Too many failed attempts. Exiting.[/bold red]")
        sys.exit(1)

    def main_menu(self):
        while True:
            self.clear_screen()
            console.print(Panel("[bold]Main Menu[/bold]"))
            console.print("1. [bold green]Add[/bold green] New Entry")
            console.print("2. [bold cyan]List[/bold cyan] Entries")
            console.print("3. [bold yellow]Search[/bold yellow] Entries")
            console.print("4. [bold magenta]Generate[/bold magenta] Password")
            console.print("5. [bold red]Exit[/bold red]")
            
            choice = Prompt.ask("Select an option", choices=["1", "2", "3", "4", "5"])
            
            if choice == "1":
                self.add_entry_ui()
            elif choice == "2":
                self.list_entries_ui()
            elif choice == "3":
                self.search_entries_ui()
            elif choice == "4":
                self.generate_password_ui()
            elif choice == "5":
                console.print("Goodbye!")
                sys.exit(0)

    def add_entry_ui(self):
        console.print("[bold]Add New Entry[/bold]")
        site = Prompt.ask("Site/Service Name")
        username = Prompt.ask("Username")
        mode = Prompt.ask("Password Input Mode", choices=["type", "generate"], default="type")
        
        if mode == "generate":
            password = generate_password(length=20)
            console.print(f"Generated Password: [bold green]{password}[/bold green]")
        else:
            password = getpass.getpass("Password: ")
            
        notes = Prompt.ask("Notes (optional)", default="")
        
        # Encrypt
        p_nonce, p_enc = self.crypto.encrypt(self.key, password) # AAD optional? Using None for simplicity now
        n_nonce, n_enc = self.crypto.encrypt(self.key, notes)
        
        self.db.add_entry(site, username, p_enc, p_nonce, n_enc, n_nonce)
        console.print("[green]Entry added successfully![/green]")
        Prompt.ask("Press Enter to return")

    def list_entries_ui(self):
        rows = self.db.get_entries()
        if not rows:
            console.print("[yellow]No entries found.[/yellow]")
            Prompt.ask("Press Enter to return")
            return

        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("ID", style="dim", width=4)
        table.add_column("Site")
        table.add_column("Username")
        
        for r in rows:
            table.add_row(str(r[0]), r[1], r[2])
            
        console.print(table)
        
        if Confirm.ask("View/Edit an entry?"):
            eid = IntPrompt.ask("Enter ID")
            self.view_entry_ui(eid)

    def search_entries_ui(self):
        q = Prompt.ask("Search query")
        rows = self.db.get_entries(q)
        if not rows:
             console.print("[yellow]No matches.[/yellow]")
        else:
            table = Table(title=f"Search Results: {q}")
            table.add_column("ID")
            table.add_column("Site")
            table.add_column("Username")
            for r in rows:
                table.add_row(str(r[0]), r[1], r[2])
            console.print(table)
            
            if Confirm.ask("View an entry?"):
                eid = IntPrompt.ask("Enter ID")
                self.view_entry_ui(eid)
        
        Prompt.ask("Press Enter to return")

    def view_entry_ui(self, entry_id):
        # Authenticate Action? (Requirement says 'view detail (con confirmacion)')
        # We already asked "View an entry?" but asking for password again is safer but annoying. 
        # We will just show ******* and ask to reveal.
        
        entry = self.db.get_entry_by_id(entry_id)
        if not entry:
            console.print("[red]Entry not found.[/red]")
            return

        console.print(Panel(f"[bold]{entry.site_name}[/bold]\nUsername: {entry.username}"))
        
        if Confirm.ask("Reveal password?"):
            try:
                dec_pass = self.crypto.decrypt(self.key, entry.password_nonce, entry.password_enc)
                dec_notes = self.crypto.decrypt(self.key, entry.notes_nonce, entry.notes_enc)
                
                console.print(f"Password: [bold red on white]{dec_pass}[/bold red on white]")
                if dec_notes:
                    console.print(f"Notes: {dec_notes}")
                    
                import pyperclip
                if Confirm.ask("Copy password to clipboard?"):
                    pyperclip.copy(dec_pass)
                    console.print("[green]Copied![/green]")

            except Exception as e:
                console.print(f"[red]Error decrypting: {e}[/red]")

        # Options to Edit/Delete
        console.print("\nOptions: [E]dit, [D]elete, [B]ack")
        opt = Prompt.ask("Choose", choices=["E", "D", "B"], default="B")
        
        if opt == "D":
            if Confirm.ask(f"Are you sure you want to delete {entry.site_name}?"):
                self.db.delete_entry(entry_id)
                console.print("[red]Deleted.[/red]")
        elif opt == "E":
            self.edit_entry_ui(entry)

    def edit_entry_ui(self, entry):
        new_site = Prompt.ask("Site", default=entry.site_name)
        new_user = Prompt.ask("Username", default=entry.username)
        
        # Need to decrypt first to show current? No, security practice: don't pre-fill secret if not needed.
        # But user wants to keep it maybe.
        # We will ask if they want to change password.
        
        new_pass_plain = None
        if Confirm.ask("Change password?"):
            mode = Prompt.ask("Mode", choices=["type", "generate"], default="type")
            if mode == "generate":
                new_pass_plain = generate_password()
                console.print(f"New Password: {new_pass_plain}")
            else:
                new_pass_plain = getpass.getpass("New Password: ")
        
        new_notes_plain = None
        if Confirm.ask("Change notes?"):
             new_notes_plain = Prompt.ask("New Notes")

        # To update, we need to re-encrypt everything that changed, or keep old ciphertexts
        # Since we don't store plaintext, we need the old plaintext if we aren't changing it?
        # Actually usually you just overwrite.
        # If user didn't change password, we keep the old blobs.
        
        pass_enc, pass_nonce = entry.password_enc, entry.password_nonce
        if new_pass_plain is not None:
            pass_nonce, pass_enc = self.crypto.encrypt(self.key, new_pass_plain)
            
        notes_enc, notes_nonce = entry.notes_enc, entry.notes_nonce
        if new_notes_plain is not None:
             notes_nonce, notes_enc = self.crypto.encrypt(self.key, new_notes_plain)
             
        self.db.update_entry(entry.id, new_site, new_user, pass_enc, pass_nonce, notes_enc, notes_nonce)
        console.print("[green]Entry updated.[/green]")

    def generate_password_ui(self):
        length = IntPrompt.ask("Length", default=16)
        pwd = generate_password(length)
        console.print(f"Result: [bold green]{pwd}[/bold green]")
        if Confirm.ask("Copy?"):
            import pyperclip
            pyperclip.copy(pwd)
        Prompt.ask("Press Enter to return")

if __name__ == "__main__":
    import secrets # ensure imported
    app = PasswordManagerApp()
    try:
        app.start()
    except KeyboardInterrupt:
        print("\nExiting...")
        sys.exit(0)
