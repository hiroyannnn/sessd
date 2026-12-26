use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to resolve local data/config directory")]
    DirUnavailable,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("random token generation failed: {0}")]
    Random(String),
    #[error("bind address must be loopback (127.0.0.1 or ::1), got {0}")]
    NonLoopbackBind(SocketAddr),
    #[error("invalid token file format at {0} (expected 64 lowercase hex chars)")]
    InvalidTokenFile(PathBuf),
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub data_dir: PathBuf,
    pub config_dir: PathBuf,
    pub db_path: PathBuf,
    pub socket_path: PathBuf,
    pub lock_path: PathBuf,
    pub token_path: PathBuf,
    pub otlp_addr: SocketAddr,
    pub max_body_bytes: usize,
    pub retention_days: i64,
    pub t3_db_path: Option<PathBuf>,
    pub t3_sync_interval_secs: u64,
}

impl AppConfig {
    pub fn load_default() -> Result<Self, ConfigError> {
        let home = dirs::home_dir().ok_or(ConfigError::DirUnavailable)?;
        let data_dir = std::env::var_os("SESSD_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/share/sessd"));
        let config_dir = std::env::var_os("SESSD_CONFIG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config/sessd"));

        let default_t3 = home.join(".t3/userdata/statev2.sqlite");
        let t3_db_path = std::env::var_os("SESSD_T3_DB")
            .map(PathBuf::from)
            .or_else(|| default_t3.exists().then_some(default_t3));

        Ok(Self {
            db_path: data_dir.join("sessd.sqlite"),
            socket_path: data_dir.join("sessd.sock"),
            lock_path: data_dir.join("sessd.lock"),
            token_path: config_dir.join("otlp.token"),
            data_dir,
            config_dir,
            otlp_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4318),
            max_body_bytes: 2 * 1024 * 1024, // 2 MiB hard cap against local DoS
            retention_days: 30,
            t3_db_path,
            t3_sync_interval_secs: 5,
        })
    }

    pub fn validate_bind_addr(addr: SocketAddr) -> Result<SocketAddr, ConfigError> {
        if !addr.ip().is_loopback() {
            return Err(ConfigError::NonLoopbackBind(addr));
        }
        Ok(addr)
    }

    pub fn ensure_dirs(&self) -> Result<(), ConfigError> {
        create_private_dir(&self.data_dir)?;
        create_private_dir(&self.config_dir)?;
        Ok(())
    }

    /// Loads existing 0600 OTLP bearer token or atomically creates a new 256-bit hex token.
    pub fn load_or_create_token(&self) -> Result<String, ConfigError> {
        self.ensure_dirs()?;
        let candidate = generate_hex_token(32)?;
        // Attempt exclusive creation first to eliminate init race conditions.
        match create_new_private_file(&self.token_path, format!("{candidate}\n").as_bytes()) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(ConfigError::Io(e)),
        }

        let token = read_regular_file_string(&self.token_path)?
            .trim()
            .to_string();
        if !is_valid_hex_token(&token) {
            return Err(ConfigError::InvalidTokenFile(self.token_path.clone()));
        }
        set_file_mode_0600(&self.token_path)?;
        Ok(token)
    }

    /// Atomically rotates the OTLP bearer token via temp file (0600) + rename.
    pub fn rotate_token(&self) -> Result<String, ConfigError> {
        self.ensure_dirs()?;
        let token = generate_hex_token(32)?;
        write_private_file_atomic(&self.token_path, format!("{token}\n").as_bytes())?;
        Ok(token)
    }

    pub fn read_token(&self) -> Result<Option<String>, ConfigError> {
        if !self.token_path.exists() {
            return Ok(None);
        }
        let token = read_regular_file_string(&self.token_path)?
            .trim()
            .to_string();
        if is_valid_hex_token(&token) {
            Ok(Some(token))
        } else {
            Err(ConfigError::InvalidTokenFile(self.token_path.clone()))
        }
    }
}

pub fn is_valid_hex_token(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn generate_hex_token(num_bytes: usize) -> Result<String, ConfigError> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::fill(&mut buf).map_err(|e| ConfigError::Random(e.to_string()))?;
    let mut out = String::with_capacity(num_bytes * 2);
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

pub fn create_private_dir(path: &Path) -> Result<(), std::io::Error> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing to use symlink or non-directory path: {}",
                    path.display()
                ),
            ));
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn read_regular_file_string(path: &Path) -> Result<String, std::io::Error> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to read symlink or non-regular file: {}",
                path.display()
            ),
        ));
    }
    fs::read_to_string(path)
}

fn create_new_private_file(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

pub fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent")
    })?;
    let nonce = generate_hex_token(8).unwrap_or_else(|_| "tmp".into());
    let tmp_path = parent.join(format!(
        ".{}.{nonce}.tmp",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("sessd")
    ));
    create_new_private_file(&tmp_path, bytes)?;
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    set_file_mode_0600(path)?;
    Ok(())
}

pub fn ensure_private_file_exists(path: &Path) -> Result<(), std::io::Error> {
    match create_new_private_file(path, &[]) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => set_file_mode_0600(path),
        Err(e) => Err(e),
    }
}

pub fn set_file_mode_0600(path: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to chmod symlink: {}", path.display()),
            ));
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_loopback_bind_addr() {
        let non_loopback: SocketAddr = "0.0.0.0:4318".parse().unwrap();
        assert!(AppConfig::validate_bind_addr(non_loopback).is_err());

        let loopback_v4: SocketAddr = "127.0.0.1:4318".parse().unwrap();
        assert!(AppConfig::validate_bind_addr(loopback_v4).is_ok());

        let loopback_v6: SocketAddr = "[::1]:4318".parse().unwrap();
        assert!(AppConfig::validate_bind_addr(loopback_v6).is_ok());
    }

    #[test]
    fn creates_reuses_and_rotates_private_token() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = AppConfig {
            data_dir: tmp.path().join("data"),
            config_dir: tmp.path().join("config"),
            db_path: tmp.path().join("data/sessd.sqlite"),
            socket_path: tmp.path().join("data/sessd.sock"),
            lock_path: tmp.path().join("data/sessd.lock"),
            token_path: tmp.path().join("config/otlp.token"),
            otlp_addr: "127.0.0.1:4318".parse().unwrap(),
            max_body_bytes: 1024,
            retention_days: 30,
            t3_db_path: None,
            t3_sync_interval_secs: 5,
        };
        let t1 = cfg.load_or_create_token().unwrap();
        assert!(is_valid_hex_token(&t1));
        let t2 = cfg.load_or_create_token().unwrap();
        assert_eq!(t1, t2);
        let t3 = cfg.rotate_token().unwrap();
        assert!(is_valid_hex_token(&t3));
        assert_ne!(t1, t3);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cfg.token_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
