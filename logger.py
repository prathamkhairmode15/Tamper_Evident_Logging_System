import hashlib
import json
import datetime
import os

class LogEntry:
    """Represents a single log entry in the tamper-evident chain."""
    def __init__(self, timestamp, event_type, description, previous_hash, current_hash=None):
        self.timestamp = timestamp
        self.event_type = event_type
        self.description = description
        self.previous_hash = previous_hash
        self.current_hash = current_hash or self.compute_hash()

    def compute_hash(self):
        """Computes SHA-256 hash of the log entry data."""
        data_string = f"{self.timestamp}{self.event_type}{self.description}{self.previous_hash}"
        return hashlib.sha256(data_string.encode()).hexdigest()

    def to_dict(self):
        """Converts the log entry to a dictionary for JSON serialization."""
        return {
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "description": self.description,
            "previous_hash": self.previous_hash,
            "current_hash": self.current_hash
        }

    @classmethod
    def from_dict(cls, data):
        """Creates a LogEntry object from a dictionary."""
        return cls(
            data["timestamp"],
            data["event_type"],
            data["description"],
            data["previous_hash"],
            data["current_hash"]
        )

class TamperEvidentLogger:
    """Manages the chain of LogEntry objects and ensures integrity."""
    def __init__(self, filepath="logs.json"):
        self.filepath = filepath
        self.logs = []
        self.load_logs()

    def add_log(self, event_type, description):
        """Adds a new log entry to the chain."""
        timestamp = datetime.datetime.now().isoformat()
        previous_hash = "0" if not self.logs else self.logs[-1].current_hash
        
        new_entry = LogEntry(timestamp, event_type, description, previous_hash)
        self.logs.append(new_entry)
        self.save_logs()
        return new_entry

    def save_logs(self):
        """Persists the log chain to the JSON file."""
        with open(self.filepath, "w") as f:
            json.dump([log.to_dict() for log in self.logs], f, indent=4)

    def load_logs(self):
        """Loads logs from the JSON file if it exists."""
        if os.path.exists(self.filepath):
            try:
                with open(self.filepath, "r") as f:
                    data = json.load(f)
                    self.logs = [LogEntry.from_dict(entry) for entry in data]
            except (json.JSONDecodeError, KeyError, TypeError) as e:
                print(f"Warning: Failed to load logs from {self.filepath}. File may be corrupted. Error: {e}")
                self.logs = []

    def verify_integrity(self):
        """
        Verifies the integrity of the log chain.
        Detects:
        - Modified entries (recomputed hash doesn't match current_hash)
        - Broken chains (previous_hash doesn't match previous entry's current_hash)
        - Reordered/Deleted entries (chain breaks or hashes mismatch)
        """
        if not self.logs:
            return True, "No logs to verify."

        for i, entry in enumerate(self.logs):
            # 1. Check if chain link is valid (detects modification of hash or reordering)
            expected_prev_hash = "0" if i == 0 else self.logs[i-1].current_hash
            if entry.previous_hash != expected_prev_hash:
                return False, f"Integrity break at index {i}: Previous hash link is invalid (possible deletion or reordering)."

            # 2. Check if internal hash is valid (detects modification of data fields)
            recomputed_hash = entry.compute_hash()
            if recomputed_hash != entry.current_hash:
                return False, f"Integrity break at index {i}: Entry content has been modified."

        return True, "Integrity verified. All logs are secure."

    def get_logs(self):
        """Returns all logs as objects."""
        return self.logs
