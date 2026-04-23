"""
Configuration for the Ransomware Detection System.
Tune detection thresholds here.
"""
from pathlib import Path

# ---------- Paths ----------
BASE_DIR = Path(__file__).parent.resolve()
LOG_DIR = BASE_DIR / "logs"
LOG_DIR.mkdir(exist_ok=True)

EVENTS_LOG = LOG_DIR / "events.csv"      # all file events
ALERTS_LOG = LOG_DIR / "alerts.csv"      # raised alerts
STATE_FILE = LOG_DIR / "state.json"      # shared runtime state for dashboard

# ---------- Detection thresholds ----------
# Rapid modification window
MOD_WINDOW_SECONDS = 10
MOD_COUNT_THRESHOLD = 50         # >50 modifications in 10s -> suspicious

# Bulk rename / suspicious-extension detection
RENAME_WINDOW_SECONDS = 15
RENAME_COUNT_THRESHOLD = 20
SUSPICIOUS_EXTENSIONS = {
    ".locked", ".enc", ".encrypted", ".crypt", ".crypted", ".cry",
    ".wcry", ".wncry", ".wnry", ".locky", ".zepto", ".cerber",
    ".aes", ".aes256", ".rnsm", ".ransom", ".pay", ".readme",
}

# Entropy
ENTROPY_THRESHOLD = 7.5          # Shannon entropy on bytes [0..8]; >7.5 ≈ encrypted/compressed
ENTROPY_SAMPLE_BYTES = 65536     # read up to 64KB for entropy

# Process activity
PROC_WINDOW_SECONDS = 10
PROC_EVENT_THRESHOLD = 30        # one process touching >30 files in 10s -> suspicious

# Alert combination
# An alert escalates to CRITICAL when this many distinct indicators fire
# within ALERT_COMBINE_WINDOW seconds.
ALERT_COMBINE_WINDOW = 20
ALERT_COMBINE_INDICATORS = 2

# ---------- Whitelist ----------
# Process names (case-insensitive) that should never raise alerts.
WHITELIST_PROCESSES = {
    "code", "code.exe", "explorer.exe", "finder", "python", "python.exe",
    "pytest", "git", "git.exe", "node", "node.exe",
}

# ---------- Auto-response (SAFE SIMULATION ONLY) ----------
# If True, the detector will only LOG that it "would" terminate the process.
# Set to False AND set ENABLE_REAL_KILL=True to actually attempt termination.
SIMULATE_AUTO_KILL = True
ENABLE_REAL_KILL = False
