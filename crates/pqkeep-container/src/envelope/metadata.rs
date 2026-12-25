//! Plaintext metadata of a key. They are **not encrypted** but protected
//! against modification via the AAD. Caution: personal data!
//! Rules: NFC-normalised, no control characters, length limits, name required.

use unicode_normalization::{UnicodeNormalization, is_nfc};

use crate::{Error, Result};

/// Maximum length of text fields in characters.
pub const MAX_FIELD_CHARS: usize = 128;
/// Maximum length of the account type.
pub const MAX_ACCOUNT_TYPE_CHARS: usize = 64;

/// Metadata (name required, rest optional).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Metadata {
    /// Name.
    pub name: String,
    /// Organisation.
    pub organization: Option<String>,
    /// Company.
    pub company: Option<String>,
    /// Department.
    pub department: Option<String>,
    /// Account type.
    pub account_type: Option<String>,
}

impl Metadata {
    /// Normalises all fields (NFC) and validates them. For new keys.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] with the field name.
    pub fn normalized(&self) -> Result<Self> {
        let nfc = |s: &String| s.nfc().collect::<String>();
        let out = Self {
            name: nfc(&self.name),
            organization: self.organization.as_ref().map(nfc),
            company: self.company.as_ref().map(nfc),
            department: self.department.as_ref().map(nfc),
            account_type: self.account_type.as_ref().map(nfc),
        };
        out.validate()?;
        Ok(out)
    }

    /// Validates the rules (when loading: text must already be NFC).
    ///
    /// # Errors
    /// [`Error::InvalidInput`] with the field name.
    pub fn validate(&self) -> Result<()> {
        check(&self.name, "name", MAX_FIELD_CHARS)?;
        let optional = [
            (&self.organization, "organization", MAX_FIELD_CHARS),
            (&self.company, "company", MAX_FIELD_CHARS),
            (&self.department, "department", MAX_FIELD_CHARS),
            (&self.account_type, "account_type", MAX_ACCOUNT_TYPE_CHARS),
        ];
        for (value, field, max) in optional {
            if let Some(v) = value {
                check(v, field, max)?;
            }
        }
        Ok(())
    }

    /// Fields in fixed order (for the AAD).
    pub(crate) fn fields(&self) -> [(&'static str, Option<&str>); 5] {
        [
            ("name", Some(self.name.as_str())),
            ("organization", self.organization.as_deref()),
            ("company", self.company.as_deref()),
            ("department", self.department.as_deref()),
            ("account_type", self.account_type.as_deref()),
        ]
    }
}

fn check(value: &str, field: &'static str, max: usize) -> Result<()> {
    let chars = value.chars().count();
    let ok = chars > 0
        && chars <= max
        && !value.trim().is_empty()
        && !value.chars().any(char::is_control)
        && is_nfc(value);
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidInput { field })
    }
}
