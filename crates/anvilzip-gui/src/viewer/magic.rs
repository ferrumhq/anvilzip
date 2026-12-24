use super::classify::{ext_in, file_extension};

#[must_use]
pub fn detect_magic_format(bytes: &[u8], file_name: &str) -> Option<&'static str> {
    if let Some(pe) = detect_pe_magic(bytes) {
        return Some(pe);
    }
    if let Some(elf) = detect_elf_magic(bytes) {
        return Some(elf);
    }
    if let Some(macho) = detect_macho_magic(bytes, file_name) {
        return Some(macho);
    }
    if bytes.starts_with(b"\0asm") {
        return Some("WebAssembly Binary");
    }
    if bytes.starts_with(b"%PDF-") {
        return Some("PDF Document");
    }
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some("PNG Image");
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("JPEG Image");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("GIF Image");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" {
        return match &bytes[8..12] {
            b"WEBP" => Some("WebP Image"),
            b"AVI " => Some("AVI Video"),
            b"WAVE" => Some("WAV Audio"),
            _ => None,
        };
    }
    if bytes.len() >= 14 && &bytes[0..2] == b"BM" && bytes[6..10] == [0, 0, 0, 0] {
        return Some("BMP Image");
    }
    if bytes.len() >= 6 && bytes[0..4] == [0x00, 0x00, 0x01, 0x00] {
        return Some("Windows Icon (ICO)");
    }
    detect_archive_or_media_magic(bytes, file_name)
}

fn detect_archive_or_media_magic(bytes: &[u8], file_name: &str) -> Option<&'static str> {
    if bytes.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return Some("7-Zip Archive");
    }
    if bytes.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return Some("Zstandard Archive");
    }
    if bytes.starts_with(&[0x1F, 0x8B]) {
        return Some("Gzip Archive");
    }
    if bytes.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) {
        return Some("XZ Archive");
    }
    if bytes.starts_with(b"BZh") {
        return Some("Bzip2 Archive");
    }
    if bytes.starts_with(b"Rar!\x1A\x07") {
        return Some("RAR Archive");
    }
    if bytes.starts_with(&[b'P', b'K', 0x03, 0x04])
        || bytes.starts_with(&[b'P', b'K', 0x05, 0x06])
        || bytes.starts_with(&[b'P', b'K', 0x07, 0x08])
    {
        return Some("ZIP Archive");
    }
    if bytes.len() >= 262 && &bytes[257..262] == b"ustar" {
        return Some("TAR Archive");
    }
    if bytes.starts_with(b"SQLite format 3\0") {
        return Some("SQLite Database");
    }
    if bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        let ext = file_extension(file_name);
        return if ext_in(ext, &["msi", "msp", "mst"]) {
            Some("Windows Installer (MSI)")
        } else {
            Some("Microsoft Compound Document")
        };
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        return Some("MP4 / QuickTime Video");
    }
    if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return Some("Matroska / WebM Video");
    }
    if bytes.starts_with(b"fLaC") {
        return Some("FLAC Audio");
    }
    if bytes.starts_with(b"OggS") {
        return Some("Ogg Audio");
    }
    if bytes.starts_with(b"ID3") {
        return Some("MP3 Audio");
    }
    None
}

fn detect_pe_magic(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 64 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]) as usize;
    let pe_end = e_lfanew.checked_add(26)?;
    if pe_end > bytes.len() || &bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }
    let characteristics = u16::from_le_bytes([bytes[e_lfanew + 22], bytes[e_lfanew + 23]]);
    let is_dll = (characteristics & 0x2000) != 0;
    let opt_magic = u16::from_le_bytes([bytes[e_lfanew + 24], bytes[e_lfanew + 25]]);
    match (opt_magic, is_dll) {
        (0x020B, true) => Some("Windows PE64 DLL"),
        (0x020B, false) => Some("Windows PE64 Executable"),
        (0x010B, true) => Some("Windows PE32 DLL"),
        (0x010B, false) => Some("Windows PE32 Executable"),
        _ => Some("Windows PE Binary"),
    }
}

fn detect_elf_magic(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 18 || &bytes[0..4] != b"\x7FELF" {
        return None;
    }
    let class = bytes[4];
    let e_type = if bytes[5] == 2 {
        u16::from_be_bytes([bytes[16], bytes[17]])
    } else {
        u16::from_le_bytes([bytes[16], bytes[17]])
    };
    match (class, e_type) {
        (2, 3) => Some("Linux ELF 64-bit Shared Object"),
        (2, 2) => Some("Linux ELF 64-bit Executable"),
        (2, _) => Some("Linux ELF 64-bit"),
        (1, 3) => Some("Linux ELF 32-bit Shared Object"),
        (1, 2) => Some("Linux ELF 32-bit Executable"),
        (1, _) => Some("Linux ELF 32-bit"),
        _ => Some("Linux ELF Binary"),
    }
}

fn detect_macho_magic(bytes: &[u8], file_name: &str) -> Option<&'static str> {
    if bytes.len() < 4 {
        return None;
    }
    match [bytes[0], bytes[1], bytes[2], bytes[3]] {
        [0xFE, 0xED, 0xFA, 0xCF] | [0xCF, 0xFA, 0xED, 0xFE] => Some("Mach-O 64-bit"),
        [0xFE, 0xED, 0xFA, 0xCE] | [0xCE, 0xFA, 0xED, 0xFE] => Some("Mach-O 32-bit"),
        [0xCA, 0xFE, 0xBA, 0xBE] => {
            if ext_in(file_extension(file_name), &["class"]) {
                Some("Java Class Bytecode")
            } else {
                Some("Mach-O Universal Binary")
            }
        }
        [0xBE, 0xBA, 0xFE, 0xCA] => Some("Mach-O Universal Binary"),
        _ => None,
    }
}
