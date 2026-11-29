//! DE: Öffentliche Debug-Unicodebereiche vor jeder privaten Laufzeiteingabe erzeugen.
//! EN: Generate public debug Unicode ranges before any private runtime input.
use std::{error::Error, fmt::Write, fs, path::Path};

pub fn write(destination: &Path) -> Result<(), Box<dyn Error>> {
    let mut table = String::from("static UNICODE_ESCAPES: &[(u32, u32)] = &[\n");
    let mut start = None;
    for scalar in 0..=0x0010_ffff {
        let escaped = char::from_u32(scalar)
            .is_some_and(|c| c.escape_debug().to_string().starts_with("\\u{"));
        if escaped {
            start.get_or_insert(scalar);
        } else if let Some(first) = start.take() {
            range(&mut table, first, scalar - 1)?;
        }
    }
    if let Some(first) = start {
        range(&mut table, first, 0x0010_ffff)?;
    }
    table.push_str("];\n");
    fs::write(destination.join("debug_escape.rs"), table)?;
    Ok(())
}

fn range(table: &mut String, first: u32, last: u32) -> std::fmt::Result {
    writeln!(
        table,
        "(0x{:04x}_{:04x}, 0x{:04x}_{:04x}),",
        first >> 16,
        first & 0xffff,
        last >> 16,
        last & 0xffff,
    )
}
