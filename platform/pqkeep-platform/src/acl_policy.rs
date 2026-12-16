//! DE: Reine Bewertung einer Windows-Zugriffsliste beim Lesen geheimer Dateien (#129). Ohne FFI,
//! damit sie auf jedem System tabellengesteuert getestet werden kann; die Abfrage am Handle liegt in
//! `windows_acl_read.rs`.
//! EN: Pure evaluation of a Windows access list when reading secret files (#129). No FFI, so it can
//! be tested table-driven on every system; the handle query lives in `windows_acl_read.rs`.

/// DE: Rechte, die Daten preisgeben. EN: Rights that disclose data.
const READ_RIGHTS: u32 = FILE_READ_DATA | GENERIC_READ;
/// DE: Rechte, die Daten ändern oder die Datei ersetzen. EN: Rights that change data or replace the file.
const WRITE_RIGHTS: u32 = FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE | GENERIC_WRITE;
/// DE: Rechte, mit denen sich jemand jedes andere Recht geben kann – zählen als Lesen und Schreiben.
/// EN: Rights that let someone grant themselves any other right – count as read and write.
const CONTROL_RIGHTS: u32 = WRITE_DAC | WRITE_OWNER | GENERIC_ALL | MAXIMUM_ALLOWED;

const FILE_READ_DATA: u32 = 0x0000_0001;
const FILE_WRITE_DATA: u32 = 0x0000_0002;
const FILE_APPEND_DATA: u32 = 0x0000_0004;
const DELETE: u32 = 0x0001_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_READ: u32 = 0x8000_0000;

/// DE: Wem ein Eintrag gilt. Vertrauenswürdig sind das eigene Konto (Token-Benutzer und
/// Standard-Eigentümer), OWNER RIGHTS, SYSTEM und Administratoren – wie unter Linux euid und root.
/// EN: Whom an entry applies to. Trusted are the own account (token user and default owner),
/// OWNER RIGHTS, SYSTEM and Administrators – like euid and root on Linux.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trustee {
    /// DE: Eigenes Konto oder gleichgestellt. EN: Own account or equivalent.
    Trusted,
    /// DE: Jedes andere Konto bzw. jede andere Gruppe. EN: Any other account or group.
    Other,
}

/// DE: Art eines ACE. EN: Kind of an ACE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AceKind {
    /// DE: Gewährt Rechte (`ACCESS_ALLOWED_ACE_TYPE`). EN: Grants rights.
    Allow,
    /// DE: Verweigert Rechte; gewährt nie etwas. EN: Denies rights; never grants anything.
    Deny,
    /// DE: Jeder andere Typ (Objekt-, Callback-, bedingte ACEs …); zählt als „gewährt alles“ (fail-closed).
    /// EN: Any other type (object, callback, conditional ACEs …); counts as "grants everything" (fail closed).
    Unknown,
}

/// DE: Ein Eintrag der DACL. EN: One DACL entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ace {
    /// DE: Art. EN: Kind.
    pub kind: AceKind,
    /// DE: `INHERIT_ONLY_ACE`: gilt nur für Kinder, nicht für diese Datei. EN: Applies to children only.
    pub inherit_only: bool,
    /// DE: Zugriffsmaske. EN: Access mask.
    pub mask: u32,
    /// DE: Begünstigter. EN: Trustee.
    pub trustee: Trustee,
}

/// DE: Was andere Konten mit der Datei tun können. EN: What other accounts can do with the file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // DE/EN: drei unabhängige Befunde / three independent findings
pub struct FileAccess {
    /// DE: Eigentümer ist nicht vertrauenswürdig. EN: Owner is not trusted.
    pub foreign_owner: bool,
    /// DE: Andere können lesen. EN: Others can read.
    pub others_read: bool,
    /// DE: Andere können schreiben, löschen oder Rechte ändern. EN: Others can write, delete or change rights.
    pub others_write: bool,
}

impl FileAccess {
    /// DE: Datenträger ohne dauerhafte ACLs (FAT): jeder kann alles, wie FAT unter Linux mit offener Maske.
    /// EN: Volume without persistent ACLs (FAT): everyone can do everything, like FAT on Linux with an open mask.
    pub const NO_ACLS: Self = Self {
        foreign_owner: false,
        others_read: true,
        others_write: true,
    };

    /// DE: Nur vertrauenswürdige Konten haben Zugriff. EN: Only trusted accounts have access.
    #[must_use]
    pub fn private(self) -> bool {
        !self.foreign_owner && !self.others_read && !self.others_write
    }
}

/// DE: Bewertet Eigentümer und DACL; `None` = NULL-DACL (jeder hat Vollzugriff).
/// EN: Evaluates owner and DACL; `None` = NULL DACL (everyone has full access).
#[must_use]
pub fn evaluate(owner: Trustee, dacl: Option<&[Ace]>) -> FileAccess {
    let mut access = FileAccess {
        foreign_owner: owner == Trustee::Other,
        ..FileAccess::default()
    };
    let Some(entries) = dacl else {
        access.others_read = true;
        access.others_write = true;
        return access;
    };
    for ace in entries {
        let mask = match ace.kind {
            AceKind::Unknown => u32::MAX,
            AceKind::Deny => continue,
            AceKind::Allow if ace.inherit_only || ace.trustee == Trustee::Trusted => continue,
            AceKind::Allow => ace.mask,
        };
        let control = mask & CONTROL_RIGHTS != 0;
        access.others_read |= control || mask & READ_RIGHTS != 0;
        access.others_write |= control || mask & WRITE_RIGHTS != 0;
    }
    access
}

#[cfg(test)]
#[path = "acl_policy_tests.rs"]
mod tests;
