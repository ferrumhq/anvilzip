#![allow(dead_code)]

const RAR5_SIG: [u8; 8] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];

pub struct Rar5Builder {
    buf: Vec<u8>,
}

impl Default for Rar5Builder {
    fn default() -> Self {
        Self::new()
    }
}

impl Rar5Builder {
    pub fn new() -> Self {
        let mut buf = Vec::from(RAR5_SIG);
        let mut main_body = Vec::new();
        push_vint(&mut main_body, 1);
        push_vint(&mut main_body, 0);
        push_vint(&mut main_body, 0);
        push_block(&mut buf, &main_body);
        Self { buf }
    }

    pub fn add_dir(&mut self, name: &str) {
        self.push_entry(name, 0x01, 0o040_755, None, &[], &[]);
    }

    pub fn add_file(&mut self, name: &str, data: &[u8]) {
        self.add_file_with_mtime(name, data, None);
    }

    pub fn add_file_with_mtime(&mut self, name: &str, data: &[u8], mtime: Option<u32>) {
        self.push_entry(name, 0x04, 0o100_644, mtime, &[], data);
    }

    pub fn add_symlink(&mut self, name: &str, target: &str) {
        let extra = build_redirection_extra(1, target);
        self.push_entry(name, 0, 0o120_777, None, &extra, &[]);
    }

    pub fn add_hardlink(&mut self, name: &str, target: &str) {
        let extra = build_redirection_extra(4, target);
        self.push_entry(name, 0, 0o100_644, None, &extra, &[]);
    }

    pub fn finish(mut self) -> Vec<u8> {
        let mut end_body = Vec::new();
        push_vint(&mut end_body, 5);
        push_vint(&mut end_body, 0);
        push_vint(&mut end_body, 0);
        push_block(&mut self.buf, &end_body);
        self.buf
    }

    fn push_entry(
        &mut self,
        name: &str,
        file_flags: u64,
        attrs: u64,
        mtime: Option<u32>,
        extra: &[u8],
        data: &[u8],
    ) {
        let mut header_flags = 0u64;
        if !extra.is_empty() {
            header_flags |= 0x01;
        }
        if !data.is_empty() {
            header_flags |= 0x02;
        }

        let mut body = Vec::new();
        push_vint(&mut body, 2);
        push_vint(&mut body, header_flags);
        if !extra.is_empty() {
            push_vint(&mut body, extra.len() as u64);
        }
        if !data.is_empty() {
            push_vint(&mut body, data.len() as u64);
        }

        let mut flags = file_flags;
        if mtime.is_some() {
            flags |= 0x02;
        }
        push_vint(&mut body, flags);
        push_vint(&mut body, data.len() as u64);
        push_vint(&mut body, attrs);
        if let Some(ts) = mtime {
            body.extend_from_slice(&ts.to_le_bytes());
        }
        if (flags & 0x04) != 0 {
            body.extend_from_slice(&crc32_ieee(data).to_le_bytes());
        }
        push_vint(&mut body, 0);
        push_vint(&mut body, 1);
        push_vint(&mut body, name.len() as u64);
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(extra);

        push_block(&mut self.buf, &body);
        self.buf.extend_from_slice(data);
    }
}

fn build_redirection_extra(redir_type: u64, target: &str) -> Vec<u8> {
    let mut rec_body = Vec::new();
    push_vint(&mut rec_body, redir_type);
    push_vint(&mut rec_body, 0);
    push_vint(&mut rec_body, target.len() as u64);
    rec_body.extend_from_slice(target.as_bytes());

    let mut extra = Vec::new();
    push_vint(&mut extra, (1 + rec_body.len()) as u64);
    push_vint(&mut extra, 5);
    extra.extend_from_slice(&rec_body);
    extra
}

fn push_vint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_block(out: &mut Vec<u8>, body: &[u8]) {
    let mut header_size = Vec::new();
    push_vint(&mut header_size, body.len() as u64);
    let mut crc_input = Vec::with_capacity(header_size.len() + body.len());
    crc_input.extend_from_slice(&header_size);
    crc_input.extend_from_slice(body);
    out.extend_from_slice(&crc32_ieee(&crc_input).to_le_bytes());
    out.extend_from_slice(&crc_input);
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}
