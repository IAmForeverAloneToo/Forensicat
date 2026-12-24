//! Encrypting to a public key and reading it back, in the format of the
//! `age` tool (<https://age-encryption.org/v1>), so that the tool alone is
//! enough to open a collection.
//!
//! An age file is a header holding a file key, wrapped for each recipient,
//! then the content in chunks of 64 KiB, each encrypted and authenticated on
//! its own with its number and with whether it is the last. So every byte is
//! checked as it is read, and a file cut short is readable up to its last
//! whole chunk.

use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub use age::stream::{StreamReader, StreamWriter};

/// The first line of an age file, which names the format.
pub const FORMAT: &str = "age-encryption.org/v1";
/// Content in each chunk but the last.
pub const CHUNK: u64 = 64 << 10;
/// What a chunk takes in the file: its content and a 16-byte tag.
pub const CHUNK_STORED: u64 = CHUNK + 16;

/// The public keys to encrypt to.
pub struct Recipients {
    names: Vec<String>,
    keys: Vec<Box<dyn age::Recipient + Send>>,
}

impl Recipients {
    /// Read keys as `age-keygen` prints them: `age1...`, the classic X25519
    /// ones, or `age1pq1...`, the post-quantum ones.
    pub fn parse<S: AsRef<str>>(given: &[S]) -> Result<Recipients, String> {
        let mut r = Recipients {
            names: Vec::new(),
            keys: Vec::new(),
        };
        for g in given {
            let g = g.as_ref().trim();
            if r.names.iter().any(|n| n == g) {
                continue;
            }
            // never repeat what may be a private key
            if g.to_ascii_uppercase().contains("AGE-SECRET-KEY") {
                return Err(
                    "this is a private key, which must never be on the host; give the public key, which starts with age1".into(),
                );
            }
            // age-keygen made these until 1.4, and they are still in use
            #[allow(deprecated)]
            let classic = g.parse::<age::x25519::Recipient>();
            if let Ok(k) = classic {
                r.keys.push(Box::new(k));
            } else if let Ok(k) = g.parse::<age::pq::Recipient>() {
                r.keys.push(Box::new(k));
            } else {
                return Err(format!(
                    "{g:?} is not an age public key (age1..., as age-keygen prints it)"
                ));
            }
            r.names.push(g.to_string());
        }
        if r.keys.is_empty() {
            return Err("no public key was given".into());
        }
        // age refuses to mix the two kinds: the file would be only as strong
        // as the weaker
        r.encryptor().map_err(|e| match e {
            age::EncryptError::IncompatibleRecipients { .. } => {
                "post-quantum keys (age1pq1...) and classic ones cannot be used together".into()
            }
            e => e.to_string(),
        })?;
        Ok(r)
    }

    pub fn names(&self) -> &[String] {
        &self.names
    }

    fn encryptor(&self) -> Result<age::Encryptor, age::EncryptError> {
        age::Encryptor::with_recipients(self.keys.iter().map(|k| &**k as &dyn age::Recipient))
    }

    /// Start an age file in `w`: writes its header.
    pub fn start<W: Write>(&self, w: W) -> io::Result<StreamWriter<W>> {
        self.encryptor().map_err(io::Error::other)?.wrap_output(w)
    }

    /// `b` as a whole age file.
    pub fn encrypt(&self, b: &[u8]) -> io::Result<Vec<u8>> {
        let mut w = self.start(Vec::new())?;
        w.write_all(b)?;
        w.finish()
    }
}

/// The private keys to open a collection with.
pub struct Identities(Vec<Box<dyn age::Identity + Send + Sync>>);

impl Identities {
    /// Read a key file as `age-keygen` writes it.
    pub fn read(path: &Path) -> Result<Identities, String> {
        let shown = path.display();
        let b = std::fs::read(path).map_err(|e| format!("{shown}: {e}"))?;
        if is_age(&b) || b.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----") {
            return Err(format!(
                "{shown} is itself encrypted; decrypt it first (age -d -o key.txt {shown})"
            ));
        }
        // the reason names a line, never what is on it
        let ids = age::IdentityFile::from_buffer(&b[..])
            .map_err(|e| format!("{shown}: {e}"))?
            .into_identities()
            .map_err(|e| format!("{shown}: {e}"))?;
        if ids.is_empty() {
            return Err(format!("{shown} holds no private key"));
        }
        Ok(Identities(ids))
    }

    /// The keys of all these files; none when there are no files.
    pub fn read_all<P: AsRef<Path>>(paths: &[P]) -> Result<Option<Identities>, String> {
        let mut all = Vec::new();
        for p in paths {
            all.extend(Identities::read(p.as_ref())?.0);
        }
        Ok((!all.is_empty()).then_some(Identities(all)))
    }

    /// Open an age file that starts where `r` stands.
    pub fn open<R: Read>(&self, r: R) -> io::Result<StreamReader<R>> {
        let bad = |e: age::DecryptError| {
            let why = match e {
                age::DecryptError::NoMatchingKeys => {
                    "none of the given private keys opens it".to_string()
                }
                age::DecryptError::Io(e) => return e,
                e => e.to_string(),
            };
            io::Error::new(io::ErrorKind::InvalidData, why)
        };
        age::Decryptor::new(r)
            .map_err(bad)?
            .decrypt(self.0.iter().map(|i| &**i as &dyn age::Identity))
            .map_err(bad)
    }

    pub fn decrypt(&self, b: &[u8]) -> io::Result<Vec<u8>> {
        let mut v = Vec::new();
        self.open(b)?.read_to_end(&mut v)?;
        Ok(v)
    }

    /// Open an age file for reading its content from `offset` on.
    pub fn open_at(&self, f: File, offset: u64) -> io::Result<StreamReader<BufReader<File>>> {
        let mut r = self.open(BufReader::with_capacity(1 << 17, f))?;
        if offset > 0 {
            // A seek to the start of a chunk makes the reader look at the
            // last chunk first, which a file cut short does not have. One
            // into the chunk does not, and then the way back is short.
            let start = offset - offset % CHUNK;
            r.seek(SeekFrom::Start(offset.max(start + 1)))?;
            r.seek(SeekFrom::Start(offset))?;
        }
        Ok(r)
    }
}

/// Whether a file starts like an age file.
pub fn is_age(b: &[u8]) -> bool {
    b.strip_prefix(FORMAT.as_bytes())
        .is_some_and(|r| r.first() == Some(&b'\n'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(deprecated)] // classic keys must keep working beside post-quantum ones
    fn keys_are_checked_and_a_private_one_is_never_repeated() {
        let id = age::x25519::Identity::generate();
        let public = id.to_public().to_string();
        let pq = age::pq::Identity::generate().to_public().to_string();
        assert!(pq.starts_with("age1pq1"), "{pq}");
        let r = Recipients::parse(&[&public, &public]).unwrap();
        assert_eq!(r.names(), std::slice::from_ref(&public));
        assert!(Recipients::parse(&[&pq]).is_ok());
        let e = Recipients::parse(&[&public, &pq]).err().unwrap();
        assert!(e.contains("together"), "{e}");
        use age::secrecy::ExposeSecret;
        let private = id.to_string().expose_secret().to_string();
        for p in [private.clone(), private.to_lowercase()] {
            let e = Recipients::parse(&[&p]).err().unwrap();
            assert!(e.contains("private key"), "{e}");
            assert!(!e.contains(&p[15..]), "{e}");
        }
        assert!(Recipients::parse(&["ssh-ed25519 AAAA"]).is_err());
        assert!(Recipients::parse(&[&public[..public.len() - 1]]).is_err());
        assert!(Recipients::parse::<&str>(&[]).is_err());
    }
}
