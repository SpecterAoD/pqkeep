//! CLI texts.

pub(super) const APP_ABOUT: &str = "PQKeep – encrypt files with post-quantum hybrid algorithms in the age and OpenPGP formats; keys live passphrase-protected in the PQKeep container.";
pub(super) const APP_AFTER: &str = "Example:\n  pqkeep age keygen --name \"Jane Doe\" --out jane.key.json\n\nPassphrases are never passed as arguments, only hidden in the terminal or via --passphrase-stdin.";
pub(super) const ARG_VERBOSE: &str = "Print additional notes (e.g. memory locking status)";
pub(super) const ARG_NAME: &str = "Name (required, max. 128 characters)";
pub(super) const ARG_ORG: &str = "Organisation (optional)";
pub(super) const ARG_COMPANY: &str = "Company (optional)";
pub(super) const ARG_DEPARTMENT: &str = "Department (optional)";
pub(super) const ARG_ACCOUNT_TYPE: &str = "Account type (optional, max. 64 characters)";
pub(super) const ARG_PROFILE: &str =
    "Argon2id profile: standard (256 MiB, default) or hardened (1 GiB)";
pub(super) const ARG_OUT: &str = "Target file";
pub(super) const ARG_PASSPHRASE_STDIN: &str =
    "Read the passphrase from standard input (one line) instead of a hidden prompt";
pub(super) const ARG_PASSPHRASE_FILE: &str = "Read the passphrase from a file (one line; readable by the owner only, e.g. a systemd credential)";
pub(super) const ARG_BATCH: &str =
    "Never prompt – missing input aborts (for scripts, cron, systemd)";
pub(super) const ARG_FORCE: &str = "Replace an existing target file (after confirmation)";
pub(super) const ARG_YES: &str = "Confirm --force without asking (for scripts)";
pub(super) const VALIDATE_ABOUT: &str =
    "Check the strength of a passphrase (all reasons, estimated entropy)";
pub(super) const VALIDATE_AFTER: &str =
    "Examples:\n  pqkeep validate\n  pqkeep validate --passphrase-stdin < file";
pub(super) const PASS_ABOUT: &str = "Generate and show a secure passphrase";
pub(super) const PASS_AFTER: &str = "Examples:\n  pqkeep passphrase\n  pqkeep passphrase --length 32 --no-ambiguous\n\nThe passphrase is the only thing on standard output; notes go to standard error.";
pub(super) const ARG_LENGTH: &str = "Length in characters (24–256, default 32)";
pub(super) const ARG_COUNT: &str = "Short form of --length, e.g. \"pqkeep passphrase 40\"";
pub(super) const ARG_MIN_BITS: &str =
    "Minimum strength of the new passphrase in bits (128–256, default 128)";
pub(super) const RATE_WEAK: &str = "too weak (below 128 bits)";
pub(super) const RATE_GOOD: &str = "good (≥ 128 bits, fit for post-quantum use)";
pub(super) const RATE_STRONG: &str = "very strong (≥ 192 bits)";
pub(super) const ARG_NO_AMBIGUOUS: &str = "Omit ambiguous characters (0 O 1 l I | ` ' \")";
pub(super) const INSPECT_ABOUT: &str = "Show a key file (no passphrase needed)";
pub(super) const INSPECT_AFTER: &str = "Example:\n  pqkeep inspect jane.key.json";
pub(super) const ARG_FILE: &str = "File";
pub(super) const ARG_KEYFILE: &str = "Key file";
pub(super) const PROMPT_PASSPHRASE: &str = "Passphrase";
pub(super) const PROMPT_NEW_PASSPHRASE: &str = "New passphrase";
pub(super) const PROMPT_CONFIRM: &str = "Repeat passphrase";
pub(super) const PROMPT_MISMATCH: &str = "The entries do not match.";
pub(super) const PROMPT_OVERWRITE: &str = "Target file exists. Replace it?";
pub(super) const MSG_NO_TTY: &str =
    "No interactive input available. Please use --passphrase-stdin.";
pub(super) const MSG_NEED_NAME_OUT: &str = "Please pass --name and --out.";
pub(super) const MSG_ABORTED: &str = "Aborted.";
pub(super) const MSG_CREATED: &str = "Key saved";
pub(super) const MSG_FINGERPRINT: &str = "Fingerprint";
pub(super) const MSG_METADATA_PLAINTEXT: &str = "Note: metadata is not encrypted.";
pub(super) const MSG_REJECTED: &str = "Passphrase rejected:";
pub(super) const MSG_STRONG: &str = "Passphrase meets all rules.";
pub(super) const MSG_ENTROPY: &str = "Estimated strength (bits)";
pub(super) const MSG_GENERATED_HINT: &str =
    "Store the passphrase safely (e.g. password manager). It is not saved.";
pub(super) const MSG_ROOT_WARNING: &str =
    "WARNING: pqkeep is running as root. This is not needed – please run as a normal user.";
pub(super) const MSG_HARDENING: &str = "Hardening";
pub(super) const MSG_ERROR: &str = "Error";
pub(super) const MSG_WARNING: &str = "Warning";
pub(super) const MSG_KEYFILE_UNSUPPORTED: &str = "unsupported version or algorithm of the key file";
pub(super) const MSG_KEYFILE_UNREADABLE: &str = "not a key file that this version of PQKeep can read (damaged, or with unknown or missing fields)";
pub(super) const LBL_TYPE: &str = "Type";
pub(super) const TYPE_KEY: &str = "Key file";
pub(super) const LBL_ALGORITHM: &str = "Algorithm";
pub(super) const LBL_KEY_ID: &str = "Fingerprint";
pub(super) const LBL_CREATED: &str = "Created (UTC)";
pub(super) const LBL_NAME: &str = "Name";
pub(super) const LBL_ORGANIZATION: &str = "Organisation";
pub(super) const LBL_COMPANY: &str = "Company";
pub(super) const LBL_DEPARTMENT: &str = "Department";
pub(super) const LBL_ACCOUNT_TYPE: &str = "Account type";
pub(super) const LBL_KDF: &str = "Argon2id";
pub(super) const HELP_ABOUT: &str = "Show help, also on topics";
pub(super) const ARG_TOPIC: &str =
    "Topic: passphrase, algorithms, container, files, security, verify";
pub(super) const HELP_AFTER: &str = "Examples:\n  pqkeep help\n  pqkeep help passphrase";
pub(super) const COMPL_ABOUT: &str = "Print shell completions";
pub(super) const COMPL_AFTER: &str =
    "Example:\n  pqkeep completions bash > ~/.local/share/bash-completion/completions/pqkeep";
pub(super) const ARG_SHELL: &str = "Shell: bash, zsh, fish";
pub(super) const MAN_ABOUT: &str = "Print the man page (roff)";
pub(super) const MAN_AFTER: &str = "Example:\n  pqkeep man > pqkeep.1 && man ./pqkeep.1";
pub(super) const HEADING_USAGE: &str = "Usage:";
pub(super) const HEADING_OPTIONS: &str = "Arguments and options";
pub(super) const FLAG_HELP: &str = "Print help";
pub(super) const FLAG_VERSION: &str = "Print version";
pub(super) const MSG_USAGE_ERROR: &str = "Usage error:";
pub(super) const PROMPT_KEY_PASSPHRASE: &str = "Key file passphrase";
pub(super) const MSG_UNKNOWN_TOPIC: &str = "Unknown topic";
pub(super) const MSG_PASS_TOO_SHORT: &str =
    "Too short for the chosen minimum strength (--min-bits); characters needed at least:";

/// Shared exit code section.
pub(super) const EXIT_CODES: &str = "Exit codes (stable interface, docs/KEYS.md):\n  0  success\n  1  error\n  2  usage error (arguments, missing input with --batch)\n  3  decryption failed (wrong passphrase/key or tampering)\n  4  passphrase too weak\n  5  target already exists\n  6  reserved\n  7  invalid signature (verify)\n  8  target without effective private file permissions";
