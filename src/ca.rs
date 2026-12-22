use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use hudsucker::rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
};
use time::{Duration, OffsetDateTime};

const CERT_FILE: &str = "peekcrab-ca.cer";
const KEY_FILE: &str = "peekcrab-ca.key";

/// CA files live next to the crate, not the process working directory.
pub fn project_ca_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("ca")
}

/// One-year window, starting yesterday so a skewed clock still accepts the CA.
pub fn validity_window(now: OffsetDateTime) -> Option<(OffsetDateTime, OffsetDateTime)> {
    let not_before = now.checked_sub(Duration::days(1))?;
    let not_after = now.checked_add(Duration::days(365))?;
    Some((not_before, not_after))
}

pub fn load_or_create(dir: &Path) -> Result<Issuer<'static, KeyPair>, Error> {
    ensure_private_dir(dir)?;

    let cert_path = dir.join(CERT_FILE);
    let key_path = dir.join(KEY_FILE);
    match (cert_path.is_file(), key_path.is_file()) {
        (true, true) => load_issuer(&cert_path, &key_path),
        (false, false) => {
            generate(&cert_path, &key_path)?;
            load_issuer(&cert_path, &key_path)
        }
        _ => Err(Error::Incomplete {
            dir: dir.to_path_buf(),
        }),
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), Error> {
    if dir.exists() {
        if !dir.is_dir() {
            return Err(Error::io(
                dir,
                io::Error::new(io::ErrorKind::AlreadyExists, "path is not a directory"),
            ));
        }
    } else {
        DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|err| Error::io(dir, err))?;
    }

    // `DirBuilder::mode` is masked by umask, so set the mode again.
    let mut permissions = fs::metadata(dir)
        .map_err(|err| Error::io(dir, err))?
        .permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(dir, permissions).map_err(|err| Error::io(dir, err))?;
    Ok(())
}

fn generate(cert_path: &Path, key_path: &Path) -> Result<(), Error> {
    let now = OffsetDateTime::now_utc();
    let (not_before, not_after) = validity_window(now).ok_or(Error::Validity)?;

    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "peekcrab");
    params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    params.key_usages.push(KeyUsagePurpose::CrlSign);
    params.not_before = not_before;
    params.not_after = not_after;

    let key_pair = KeyPair::generate_for(&hudsucker::rcgen::PKCS_ECDSA_P256_SHA256)?;
    let certificate = params.self_signed(&key_pair)?;

    write_private_key(key_path, &key_pair.serialize_pem())?;
    write_certificate(cert_path, &certificate.pem())?;
    Ok(())
}

fn write_private_key(path: &Path, pem: &str) -> Result<(), Error> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|err| Error::io(path, err))?;
    file.write_all(pem.as_bytes())
        .map_err(|err| Error::io(path, err))?;
    // `OpenOptions::mode` is masked by umask, so set the mode again.
    let mut permissions = file
        .metadata()
        .map_err(|err| Error::io(path, err))?
        .permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(path, permissions).map_err(|err| Error::io(path, err))?;
    Ok(())
}

fn write_certificate(path: &Path, pem: &str) -> Result<(), Error> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(path)
        .map_err(|err| Error::io(path, err))?;
    file.write_all(pem.as_bytes())
        .map_err(|err| Error::io(path, err))?;
    Ok(())
}

fn load_issuer(cert_path: &Path, key_path: &Path) -> Result<Issuer<'static, KeyPair>, Error> {
    let certificate = fs::read_to_string(cert_path).map_err(|err| Error::io(cert_path, err))?;
    let key = fs::read_to_string(key_path).map_err(|err| Error::io(key_path, err))?;
    let key_pair = KeyPair::from_pem(&key)?;
    Ok(Issuer::from_ca_cert_pem(&certificate, key_pair)?)
}

#[derive(Debug)]
pub enum Error {
    Io { path: PathBuf, source: io::Error },
    Incomplete { dir: PathBuf },
    Certificate(hudsucker::rcgen::Error),
    Validity,
}

impl Error {
    fn io(path: &Path, source: io::Error) -> Self {
        Self::Io {
            path: path.to_path_buf(),
            source,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(
                    formatter,
                    "certificate authority ({path}): {source}",
                    path = path.display()
                )
            }
            Self::Incomplete { dir } => write!(
                formatter,
                "certificate authority in {} is incomplete; delete it and start again",
                dir.display()
            ),
            Self::Certificate(source) => write!(formatter, "certificate authority: {source}"),
            Self::Validity => write!(formatter, "certificate authority validity is out of range"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Certificate(source) => Some(source),
            Self::Incomplete { .. } | Self::Validity => None,
        }
    }
}

impl From<hudsucker::rcgen::Error> for Error {
    fn from(source: hudsucker::rcgen::Error) -> Self {
        Self::Certificate(source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "peekcrab-ca-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("clock")
                    .as_nanos()
            ));
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).expect("metadata").permissions().mode() & 0o777
    }

    #[test]
    fn project_ca_dir_is_under_the_crate_root() {
        let dir = project_ca_dir();
        assert!(dir.is_absolute());
        assert_eq!(dir, Path::new(env!("CARGO_MANIFEST_DIR")).join("ca"));
    }

    #[test]
    fn validity_lasts_one_year() {
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("timestamp");
        let (not_before, not_after) = validity_window(now).expect("window");
        assert_eq!(
            not_before,
            now.checked_sub(Duration::days(1)).expect("start")
        );
        assert_eq!(
            not_after,
            now.checked_add(Duration::days(365)).expect("end")
        );
    }

    #[test]
    fn creates_a_private_ca_and_reuses_it() {
        let dir = TempDir::new();
        load_or_create(dir.path()).expect("create");

        assert_eq!(mode(dir.path()), 0o700);
        let key_path = dir.path().join(KEY_FILE);
        let cert_path = dir.path().join(CERT_FILE);
        assert_eq!(mode(&key_path), 0o600);
        let key = fs::read(&key_path).expect("key");
        let cert = fs::read(&cert_path).expect("cert");
        assert!(cert.starts_with(b"-----BEGIN CERTIFICATE-----"));

        load_or_create(dir.path()).expect("reuse");
        assert_eq!(fs::read(&key_path).expect("key"), key);
        assert_eq!(fs::read(&cert_path).expect("cert"), cert);
    }

    #[test]
    fn refuses_an_incomplete_ca() {
        let dir = TempDir::new();
        load_or_create(dir.path()).expect("create");
        let key_path = dir.path().join(KEY_FILE);
        let key = fs::read(&key_path).expect("key");

        fs::remove_file(dir.path().join(CERT_FILE)).expect("remove cert");
        let error = load_or_create(dir.path()).expect_err("cert missing");
        assert!(matches!(error, Error::Incomplete { .. }));
        assert_eq!(fs::read(&key_path).expect("key"), key);

        fs::remove_file(&key_path).expect("remove key");
        fs::write(dir.path().join(CERT_FILE), "cert").expect("restore cert");
        let error = load_or_create(dir.path()).expect_err("key missing");
        assert!(matches!(error, Error::Incomplete { .. }));
    }
}
