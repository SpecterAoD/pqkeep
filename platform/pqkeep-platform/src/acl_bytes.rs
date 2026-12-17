//! DE: Liest einen selbstrelativen Windows-Sicherheitsdeskriptor (Eigentümer und DACL) aus Bytes – ohne
//! `unsafe`, mit Grenzprüfung jedes Felds (#129). Beschädigte Daten ergeben `None` (fail-closed).
//! EN: Reads a self-relative Windows security descriptor (owner and DACL) from bytes – without `unsafe`,
//! bounds-checking every field (#129). Corrupt data yields `None` (fail closed).

use crate::acl_policy::{Ace, AceKind, FileAccess, Trustee, evaluate};

/// DE/EN: SYSTEM (S-1-5-18).
pub const SYSTEM: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
/// DE/EN: BUILTIN\Administrators (S-1-5-32-544).
const ADMINISTRATORS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];
/// DE/EN: OWNER RIGHTS (S-1-3-4).
pub const OWNER_RIGHTS: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0];

const SE_DACL_PRESENT: u16 = 0x0004;
const SE_SELF_RELATIVE: u16 = 0x8000;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const INHERIT_ONLY_ACE: u8 = 0x08;
/// DE/EN: `ACCESS_DENIED_ACE_TYPE` und Varianten / and variants (object, callback, callback object).
const DENY_TYPES: [u8; 4] = [1, 6, 10, 12];

/// DE: Bewertet einen selbstrelativen Deskriptor; `own` sind die SIDs des eigenen Kontos (Token-Benutzer,
/// Standard-Eigentümer). `None` = beschädigt.
/// EN: Evaluates a self-relative descriptor; `own` are the own account's SIDs (token user, default
/// owner). `None` = corrupt.
#[must_use]
pub fn access(descriptor: &[u8], own: &[&[u8]]) -> Option<FileAccess> {
    let control = u16_at(descriptor, 2)?;
    let owner = owner(descriptor)?;
    let classify = |sid: &[u8]| {
        let trusted = own.contains(&sid) || [SYSTEM, ADMINISTRATORS, OWNER_RIGHTS].contains(&sid);
        if trusted {
            Trustee::Trusted
        } else {
            Trustee::Other
        }
    };
    let dacl_offset = Some(offset(descriptor, 16)?).filter(|&o| o != 0);
    // DE: Ohne DACL bzw. mit Offset 0 = NULL-DACL (jeder hat Vollzugriff). EN: Absent / offset 0 = NULL DACL.
    let Some(start) = dacl_offset.filter(|_| control & SE_DACL_PRESENT != 0) else {
        return Some(evaluate(classify(owner), None));
    };
    let entries = aces(descriptor.get(start..)?)?
        .into_iter()
        .map(|(kind, inherit_only, mask, sid)| Ace {
            kind,
            inherit_only,
            mask,
            trustee: sid.map_or(Trustee::Other, classify),
        })
        .collect::<Vec<_>>();
    Some(evaluate(classify(owner), Some(&entries)))
}

/// DE: Gewährt die DACL eines Kernel-Objekts (Prozess, Thread) außer `full` niemandem mehr als `allowed`
/// (#149)? Verlangt einen wirksamen OWNER-RIGHTS-Eintrag (er hebt die impliziten Eigentümerrechte wie
/// `WRITE_DAC` auf). `false` bei fehlender/NULL-DACL oder unbekanntem ACE-Typ; `None` = beschädigt. Das Kennzeichen
/// „geschützt“ zählt hier nicht: Prozesse und Threads erben nichts von einem Elternobjekt.
/// EN: Does the DACL of a kernel object (process, thread) grant nobody except `full` more than `allowed`
/// (#149)? Requires an effective OWNER RIGHTS entry (it removes the owner's implicit rights such as
/// `WRITE_DAC`). `false` for a missing/NULL DACL or an unknown ACE type; `None` = corrupt. The "protected" flag
/// does not matter here: processes and threads inherit nothing from a parent object.
#[must_use]
pub fn limited(descriptor: &[u8], full: &[&[u8]], allowed: u32) -> Option<bool> {
    let control = u16_at(descriptor, 2)?;
    if descriptor.first() != Some(&1) || control & SE_SELF_RELATIVE == 0 {
        return None;
    }
    let start = offset(descriptor, 16)?;
    if control & SE_DACL_PRESENT == 0 || start == 0 {
        return Some(false);
    }
    let entries = aces(descriptor.get(start..)?)?;
    let owner_rights = entries.iter().any(|&(kind, inherit_only, _, sid)| {
        kind == AceKind::Allow && !inherit_only && sid == Some(OWNER_RIGHTS)
    });
    Some(
        owner_rights
            && entries
                .iter()
                .all(|&(kind, inherit_only, mask, sid)| match kind {
                    AceKind::Unknown => false,
                    AceKind::Deny => true,
                    AceKind::Allow => {
                        inherit_only
                            || sid.is_some_and(|s| full.contains(&s))
                            || mask & !allowed == 0
                    }
                }),
    )
}

/// DE: Eigentümer-SID eines selbstrelativen Deskriptors; `None` = beschädigt oder ohne Eigentümer.
/// EN: Owner SID of a self-relative descriptor; `None` = corrupt or without owner.
#[must_use]
pub fn owner(descriptor: &[u8]) -> Option<&[u8]> {
    let control = u16_at(descriptor, 2)?;
    if descriptor.first() != Some(&1) || control & SE_SELF_RELATIVE == 0 {
        return None;
    }
    sid_at(
        descriptor,
        Some(offset(descriptor, 4)?).filter(|&o| o != 0)?,
    )
}

type RawAce<'a> = (AceKind, bool, u32, Option<&'a [u8]>);

/// DE: Liest alle ACEs einer ACL (Kopf 8 Byte, dann Einträge). EN: Reads all ACEs of an ACL.
fn aces(acl: &[u8]) -> Option<Vec<RawAce<'_>>> {
    let acl = acl.get(..usize::from(u16_at(acl, 2)?))?;
    let count = u16_at(acl, 4)?;
    let mut entries = Vec::with_capacity(usize::from(count));
    let mut at = 8usize;
    for _ in 0..count {
        let size = usize::from(u16_at(acl, at + 2)?);
        // DE: Kopf + Maske + kleinste SID = 16 Byte. EN: Header + mask + smallest SID = 16 bytes.
        if size < 16 || size % 4 != 0 {
            return None;
        }
        let ace = acl.get(at..at.checked_add(size)?)?;
        let (ace_type, flags) = (ace[0], ace[1]);
        let inherit_only = flags & INHERIT_ONLY_ACE != 0;
        entries.push(if ace_type == ACCESS_ALLOWED_ACE_TYPE {
            let sid = sid_at(ace, 8)?;
            (AceKind::Allow, inherit_only, u32_at(ace, 4)?, Some(sid))
        } else if DENY_TYPES.contains(&ace_type) {
            (AceKind::Deny, inherit_only, 0, None)
        } else {
            (AceKind::Unknown, inherit_only, 0, None)
        });
        at += size;
    }
    Some(entries)
}

/// DE: SID ab `at`: Revision 1, höchstens 15 Unterautoritäten, vollständig in `bytes`.
/// EN: SID at `at`: revision 1, at most 15 sub-authorities, fully inside `bytes`.
#[must_use]
pub fn sid_at(bytes: &[u8], at: usize) -> Option<&[u8]> {
    let count = *bytes.get(at.checked_add(1)?)?;
    if *bytes.get(at)? != 1 || count > 15 {
        return None;
    }
    bytes.get(at..at.checked_add(8 + 4 * usize::from(count))?)
}

fn offset(bytes: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u32_at(bytes, at)?).ok()
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

#[cfg(test)]
#[path = "acl_bytes_tests.rs"]
mod tests;
