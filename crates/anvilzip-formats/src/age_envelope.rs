//! Passphrase envelope in the `age` v1 format around a finished tar-family stream.

use std::io::{self, Read, Seek, SeekFrom, Write};
use std::iter;

use age::scrypt;
use age::secrecy::SecretString;
pub use age::stream::{StreamReader, StreamWriter};
use age::{DecryptError, Decryptor, Encryptor};
use anvilzip_types::{AnvilZipError, Result};

const HEADER_PREFIX: &[u8] = b"age-encryption.org/v1\n";

/// 256 MiB of memory per key derivation.
const WRITE_WORK_FACTOR: u8 = 18;

/// 512 MiB: the sandboxed worker is capped at 1 GiB.
const MAX_READ_WORK_FACTOR: u8 = 19;

/// Reports whether `reader` starts with an `age` v1 header, leaving the cursor at `0`.
///
/// # Errors
///
/// Returns seek or read errors from `reader`.
pub fn is_age_stream<R: Read + Seek>(reader: &mut R) -> io::Result<bool> {
    reader.seek(SeekFrom::Start(0))?;
    let mut head = [0u8; HEADER_PREFIX.len()];
    let matched = match reader.read_exact(&mut head) {
        Ok(()) => head == HEADER_PREFIX,
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => false,
        Err(err) => return Err(err),
    };
    reader.seek(SeekFrom::Start(0))?;
    Ok(matched)
}

/// Wraps `out` so that everything written is encrypted to `password`.
///
/// The caller must call [`StreamWriter::finish`]; without it the output is truncated.
///
/// # Errors
///
/// Returns [`AnvilZipError::Io`] if the header cannot be built or written.
pub fn encrypt_writer<W: Write>(out: W, password: &str) -> Result<StreamWriter<W>> {
    let mut recipient = scrypt::Recipient::new(SecretString::from(password.to_owned()));
    recipient.set_work_factor(WRITE_WORK_FACTOR);
    let encryptor = Encryptor::with_recipients(iter::once(&recipient as &dyn age::Recipient))
        .map_err(|err| AnvilZipError::Io(io::Error::other(err.to_string())))?;
    Ok(encryptor.wrap_output(out)?)
}

/// Opens an `age` stream that starts at the beginning of `input`.
///
/// Reading fails on the first chunk that does not authenticate, and seeking to the end
/// fails on a truncated stream.
///
/// # Errors
///
/// Returns [`AnvilZipError::InvalidPassword`], [`AnvilZipError::UnsupportedFormat`] for a
/// key-based file or a work factor above the limit, or
/// [`AnvilZipError::CorruptArchive`] for a damaged header.
pub fn decrypt_reader<R: Read + Seek>(input: R, password: &str) -> Result<StreamReader<R>> {
    let mut identity = scrypt::Identity::new(SecretString::from(password.to_owned()));
    identity.set_max_work_factor(MAX_READ_WORK_FACTOR);
    Decryptor::new(input)
        .and_then(|decryptor| decryptor.decrypt(iter::once(&identity as &dyn age::Identity)))
        .map_err(map_decrypt_error)
}

fn map_decrypt_error(err: DecryptError) -> AnvilZipError {
    match err {
        DecryptError::DecryptionFailed | DecryptError::KeyDecryptionFailed => {
            AnvilZipError::InvalidPassword
        }
        DecryptError::ExcessiveWork { required, .. } => AnvilZipError::UnsupportedFormat(format!(
            "this .age file needs too much memory to open \
             (scrypt work factor {required}, limit {MAX_READ_WORK_FACTOR})"
        )),
        DecryptError::NoMatchingKeys => AnvilZipError::UnsupportedFormat(
            "this .age file is encrypted to a key, not a password".to_owned(),
        ),
        DecryptError::Io(err)
            if !matches!(
                err.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
            ) =>
        {
            AnvilZipError::Io(err)
        }
        other => AnvilZipError::CorruptArchive {
            context: format!("damaged age header: {other}"),
        },
    }
}
