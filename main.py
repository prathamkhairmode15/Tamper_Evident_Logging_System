import sys
from logger import TamperEvidentLogger

def display_menu():
    """Prints the CLI menu options."""
    print("\n--- Tamper-Evident Logging System ---")
    print("1. Add Log Entry")
    print("2. View Logs")
    print("3. Verify Logs")
    print("4. Exit")
    print("-------------------------------------")

def main():
    """Main CLI handler loop."""
    logger = TamperEvidentLogger()

    while True:
        display_menu()
        choice = input("Enter your choice (1-4): ").strip()

        if choice == '1':
            event_type = input("Enter Event Type (e.g., LOGIN, TRANSACTION): ").strip().upper()
            description = input("Enter Event Description: ").strip()
            
            if not event_type or not description:
                print("Error: Event Type and Description cannot be empty.")
                continue

            entry = logger.add_log(event_type, description)
            print(f"\n[+] Log added successfully at {entry.timestamp}")
            print(f"Current Hash: {entry.current_hash[:16]}...")

        elif choice == '2':
            logs = logger.get_logs()
            if not logs:
                print("\n[!] No logs found.")
                continue

            print("\n--- Current Log Chain ---")
            for i, log in enumerate(logs):
                print(f"Index:       {i}")
                print(f"Timestamp:   {log.timestamp}")
                print(f"Event:       {log.event_type}")
                print(f"Description: {log.description}")
                print(f"Prev Hash:   {log.previous_hash[:16]}...")
                print(f"Curr Hash:   {log.current_hash[:16]}...")
                print("-" * 30)

        elif choice == '3':
            print("\n[*] Verifying integrity...")
            is_valid, message = logger.verify_integrity()
            if is_valid:
                print(f"SUCCESS: {message}")
            else:
                print(f"ALERT: {message}")

        elif choice == '4':
            print("Exiting. Goodbye!")
            sys.exit(0)

        else:
            print("Invalid choice. Please enter a number between 1 and 4.")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nExiting. Goodbye!")
        sys.exit(0)
