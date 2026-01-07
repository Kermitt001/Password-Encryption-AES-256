from src.cli import PasswordManagerApp
import sys

if __name__ == "__main__":
    app = PasswordManagerApp()
    try:
        app.start()
    except KeyboardInterrupt:
        print("\nGoodbye.")
        sys.exit(0)
