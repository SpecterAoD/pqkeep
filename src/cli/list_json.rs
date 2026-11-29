//! DE: Geprüfte Metadaten ohne gewöhnliche Summary-/Value-/Zahlen-/Escape-Records ausgeben.
//! EN: Disclose verified metadata without ordinary summary/value/number/escape records.
use pqkeep::{
    files::{EntryKind, ListEntry, Listing, Report},
    security::output::DisclosureWriter,
};
use std::io::{self, Write};

fn unavailable() -> io::Error {
    io::Error::other("protected listing output unavailable")
}

fn entry<W: Write>(out: &mut DisclosureWriter<'_, W>, entry: &ListEntry) -> io::Result<()> {
    out.write_text("{\"bytes\":")?;
    match entry.bytes {
        Some(bytes) => out.write_u64(bytes)?,
        None => out.write_text("null")?,
    }
    out.write_text(",\"kind\":")?;
    out.write_json_string(match entry.kind {
        EntryKind::File => "file",
        EntryKind::Directory => "directory",
    })?;
    out.write_text(",\"path\":")?;
    out.write_json_string(entry.path.expose().map_err(|_| unavailable())?)?;
    out.write_text("}")
}

fn summary<W: Write>(out: &mut DisclosureWriter<'_, W>, report: &Report) -> io::Result<()> {
    out.write_text("{\"bytes\":")?;
    out.write_u64(report.bytes())?;
    out.write_text(",\"directories\":")?;
    out.write_u64(report.directories())?;
    out.write_text(",\"files\":")?;
    out.write_u64(report.files())?;
    out.write_text("}")
}

pub(super) fn write(out: &mut impl Write, listing: &Listing, source: &str) -> io::Result<()> {
    // DE: Cursor und Encoder vor Ausgabe sperren, alle Pfad-Borrows vorab prüfen.
    // EN: Lock cursor/encoder before output and validate every path borrow first.
    let mut entries = listing.entries().try_iter().map_err(|_| unavailable())?;
    for entry in entries.by_ref() {
        entry.path.expose().map_err(|_| unavailable())?;
    }
    entries.rewind();
    let mut out = DisclosureWriter::new(out).map_err(|_| unavailable())?;
    out.write_text(
        "{\"authentication\":\"container_integrity\",\"command\":\"list\",\"entries\":[",
    )?;
    if let Some(first) = entries.next() {
        entry(&mut out, first)?;
        for item in entries {
            out.write_text(",")?;
            entry(&mut out, item)?;
        }
    }
    out.write_text("],\"exit_code\":0,\"ok\":true,\"schema\":")?;
    out.write_json_string(super::list_cmd::SCHEMA)?;
    out.write_text(",\"source\":")?;
    out.write_json_string(source)?;
    out.write_text(",\"summary\":")?;
    summary(&mut out, listing.report())?;
    out.write_text("}\n")?;
    out.flush()
}
