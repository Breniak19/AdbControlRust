use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libadb::error::AuthError;
use libadb::keys::rsa::rand_core::OsRng;
use libadb::keys::{AdbKey, KeyName};
use libadb::pairing::{self, PairingError};
use libadb::shell::v2 as shell_v2;
use libadb::tls::{TlsClientConfig, TlsIdentity};
use libadb::transport::runtime::{Runtime as AdbRuntime, Tokio};
use libadb::transport::tls::MaybeTls;
use libadb::{Connection, ConnectionConfig, HostBanner};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};

type AdbConnection = Connection<MaybeTls<libadb::TokioTcp>>;

const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(25);
const PAIR_TIMEOUT: Duration = Duration::from_secs(25);
const INBOX_FILE: &str = "adb_native_inbox.json";

#[derive(Serialize, Clone)]
struct PackageInfo {
    name: String,
    system: bool,
    disabled: bool,
}

#[derive(Serialize, Clone, Debug)]
struct ConnectedInfo {
    host: String,
    port: u16,
    banner: String,
}

#[derive(Serialize, Clone, Debug)]
struct MemoryInfo {
    total_mb: f64,
    used_mb: f64,
    available_mb: f64,
    percent: f64,
}

#[derive(Serialize, Clone, Debug)]
struct PairOutcome {
    guid: String,
    connected: bool,
    host: Option<String>,
    port: Option<u16>,
    message: String,
}

#[derive(Serialize, Clone, Debug, Default)]
struct AppStatus {
    connected: bool,
    host: Option<String>,
    port: Option<u16>,
    banner: Option<String>,
    notification_active: bool,
}

#[derive(Serialize, Clone, Debug)]
struct StartNotificationResult {
    active: bool,
    message: String,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
struct DiscoveredService {
    name: String,
    host: String,
    port: u16,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
struct DiscoveryResult {
    #[serde(default)]
    pairing: Vec<DiscoveredService>,
    #[serde(default)]
    connect: Vec<DiscoveredService>,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
struct PermissionResult {
    notifications: bool,
    nearby: bool,
    all: bool,
}

#[derive(Deserialize, Debug, Default)]
struct StoragePaths {
    #[serde(default)]
    files: String,
    #[serde(default)]
    cache: String,
}

#[derive(Deserialize, Debug)]
struct InboxMessage {
    action: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    ts: Option<u64>,
}

#[derive(Clone, Serialize)]
struct NativeEvent {
    stage: String,
    message: String,
    connected: bool,
    host: Option<String>,
    port: Option<u16>,
    guid: Option<String>,
}

fn write_key_file(path: &Path, bytes: &[u8], private: bool) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn persist_key(dir: &Path, key: &AdbKey) -> Result<(), String> {
    let private_path = dir.join("adbkey");
    let public_path = dir.join("adbkey.pub");
    let pem = key
        .to_pkcs8_pem()
        .map_err(|e| format!("No se pudo exportar la clave ADB: {e}"))?;
    write_key_file(&private_path, pem.as_bytes(), true)
        .map_err(|e| format!("{}: {e}", private_path.display()))?;
    write_key_file(&public_path, key.public_key_line(), false)
        .map_err(|e| format!("{}: {e}", public_path.display()))?;
    Ok(())
}

fn load_or_create_identity(
    dirs: Vec<PathBuf>,
) -> Result<(AdbKey, TlsClientConfig), String> {
    let mut rng = OsRng;
    let name = KeyName::new("adbcontrol@android")
        .map_err(|e| format!("Nombre de clave ADB inválido: {e}"))?;
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut candidates: Vec<PathBuf> = Vec::new();
    for dir in dirs {
        if seen.insert(dir.clone()) {
            candidates.push(dir);
        }
    }

    // 1) Intentar cargar una clave existente de algún directorio candidato.
    let mut key: Option<AdbKey> = None;
    let mut storage: Option<PathBuf> = None;
    for dir in &candidates {
        if let Err(e) = fs::create_dir_all(dir) {
            eprintln!(
                "[ADB Control] No se pudo crear el directorio {}: {e}",
                dir.display()
            );
            continue;
        }
        let private_path = dir.join("adbkey");
        match fs::read_to_string(&private_path) {
            Ok(pem) if !pem.trim().is_empty() => {
                let parsed = if pem.contains("BEGIN RSA PRIVATE KEY") {
                    AdbKey::from_pkcs1_pem(&pem, &mut rng, name)
                } else {
                    AdbKey::from_pkcs8_pem(&pem, &mut rng, name)
                };
                match parsed {
                    Ok(loaded) => {
                        eprintln!(
                            "[ADB Control] Clave ADB cargada desde {}",
                            private_path.display()
                        );
                        key = Some(loaded);
                        storage = Some(dir.clone());
                        break;
                    }
                    Err(e) => {
                        eprintln!(
                            "[ADB Control] Clave ADB inválida en {}: {e}",
                            private_path.display()
                        );
                    }
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                eprintln!(
                    "[ADB Control] No se pudo leer {}: {e}",
                    private_path.display()
                );
            }
        }
    }

    // 2) Si no existe, generar la clave (RSA-2048) en memoria.
    let key = match key {
        Some(loaded) => loaded,
        None => AdbKey::generate(&mut rng, name)
            .map_err(|e| format!("No se pudo generar la clave RSA ADB: {e}"))?,
    };

    // 3) Asegurar que adbkey y adbkey.pub quedan guardados en un directorio escribible.
    if let Some(dir) = storage.clone() {
        let private_ok = dir.join("adbkey").is_file();
        let public_ok = dir.join("adbkey.pub").is_file();
        if !private_ok || !public_ok {
            match persist_key(&dir, &key) {
                Ok(()) => eprintln!(
                    "[ADB Control] Clave ADB guardada en {}",
                    dir.display()
                ),
                Err(e) => {
                    eprintln!(
                        "[ADB Control] No se pudo guardar la clave ADB en {}: {e}",
                        dir.display()
                    );
                    storage = None;
                }
            }
        }
    }

    if storage.is_none() {
        for dir in &candidates {
            if let Err(e) = fs::create_dir_all(dir) {
                eprintln!(
                    "[ADB Control] No se pudo crear el directorio {}: {e}",
                    dir.display()
                );
                continue;
            }
            match persist_key(dir, &key) {
                Ok(()) => {
                    eprintln!("[ADB Control] Clave ADB guardada en {}", dir.display());
                    storage = Some(dir.clone());
                    break;
                }
                Err(e) => {
                    eprintln!(
                        "[ADB Control] No se pudo guardar la clave ADB en {}: {e}",
                        dir.display()
                    );
                }
            }
        }
    }

    if storage.is_none() {
        eprintln!(
            "[ADB Control] Aviso: ningún directorio es escribible; usando clave ADB solo en memoria para esta sesión."
        );
    }

    let identity = TlsIdentity::from_key(&key, &mut rng)
        .map_err(|e| format!("No se pudo crear el certificado TLS de la clave ADB: {e}"))?;
    let tls = TlsClientConfig::adb(&identity)
        .map_err(|e| format!("No se pudo configurar TLS para ADB: {e}"))?;
    Ok((key, tls))
}

struct Core {
    dirs: Vec<PathBuf>,
    #[cfg(target_os = "android")]
    native: Option<native::NativeBridge<tauri::Wry>>,
    key: Option<AdbKey>,
    tls: Option<TlsClientConfig>,
    conn: Option<AdbConnection>,
    connected: Option<ConnectedInfo>,
}

impl Core {
    fn new(dirs: Vec<PathBuf>) -> Self {
        Self {
            dirs,
            #[cfg(target_os = "android")]
            native: None,
            key: None,
            tls: None,
            conn: None,
            connected: None,
        }
    }

    async fn ensure_key(&mut self) -> Result<(), String> {
        if self.key.is_some() && self.tls.is_some() {
            return Ok(());
        }
        let mut candidates = self.dirs.clone();
        #[cfg(target_os = "android")]
        {
            if let Some(native) = &self.native {
                match native
                    .call::<StoragePaths>("getStoragePaths", serde_json::json!({}))
                    .await
                {
                    Ok(paths) => {
                        let mut front: Vec<PathBuf> = Vec::new();
                        if !paths.files.trim().is_empty() {
                            front.push(PathBuf::from(paths.files.trim()));
                        }
                        if !paths.cache.trim().is_empty() {
                            front.push(PathBuf::from(paths.cache.trim()));
                        }
                        front.extend(candidates);
                        candidates = front;
                    }
                    Err(e) => {
                        eprintln!(
                            "[ADB Control] No se pudieron obtener las rutas nativas de almacenamiento: {e}"
                        );
                    }
                }
            }
        }
        let (key, tls) = tokio::task::spawn_blocking(move || -> Result<(AdbKey, TlsClientConfig), String> {
            load_or_create_identity(candidates)
        })
        .await
        .map_err(|e| format!("Error interno generando la clave ADB: {e}"))??;

        self.key = Some(key);
        self.tls = Some(tls);
        Ok(())
    }

    async fn pair_only(&mut self, host: &str, port: u16, code: &str) -> Result<String, String> {
        self.ensure_key().await?;
        let tls = self
            .tls
            .clone()
            .ok_or_else(|| "La configuración TLS no está disponible".to_string())?;
        let host_owned = host.to_string();

        let tcp = tokio::time::timeout(
            Duration::from_secs(8),
            <Tokio as AdbRuntime>::connect_tcp(&host_owned, port),
        )
        .await
        .map_err(|_| format!("Tiempo de espera agotado conectando al puerto de emparejamiento {host}:{port}"))?
        .map_err(|e| format!("No se pudo conectar al puerto de emparejamiento {host}:{port}: {e}"))?;

        let mut transport = MaybeTls::plain(tcp);
        let key = self
            .key
            .as_ref()
            .ok_or_else(|| "La clave ADB no está disponible".to_string())?;
        let mut rng = OsRng;

        let result = tokio::time::timeout(
            PAIR_TIMEOUT,
            pairing::pair(&mut transport, &tls, key, code, &mut rng),
        )
        .await;

        match result {
            Err(_) => Err(format!(
                "Tiempo de espera agotado durante el emparejamiento con {host}:{port}. Verifica que la pantalla de emparejamiento siga abierta y que el código no haya caducado."
            )),
            Ok(Err(PairingError::WrongCode)) => Err(
                "Código de emparejamiento incorrecto. Verifica los 6 dígitos e inténtalo de nuevo."
                    .to_string(),
            ),
            Ok(Err(PairingError::Closed)) => Err(
                "El dispositivo cerró la conexión de emparejamiento. El código puede haber caducado o ser incorrecto; genera uno nuevo en Depuración inalámbrica."
                    .to_string(),
            ),
            Ok(Err(e)) => Err(format!("No se pudo emparejar con {host}:{port}: {e}")),
            Ok(Ok(paired)) => Ok(paired.guid),
        }
    }

    async fn try_connect(&mut self, host: &str, port: u16) -> Result<ConnectedInfo, (String, bool)> {
        self.conn = None;
        self.connected = None;
        if let Err(e) = self.ensure_key().await {
            return Err((e, false));
        }
        let tls = match self.tls.clone() {
            Some(t) => t,
            None => return Err(("La configuración TLS no está disponible".to_string(), false)),
        };
        let host_owned = host.to_string();

        let tcp = match tokio::time::timeout(
            TCP_CONNECT_TIMEOUT,
            <Tokio as AdbRuntime>::connect_tcp(&host_owned, port),
        )
        .await
        {
            Err(_) => {
                return Err((
                    format!("Tiempo de espera agotado conectando a {host}:{port}"),
                    false,
                ))
            }
            Ok(Err(e)) => {
                return Err((
                    format!("No se pudo conectar a {host}:{port}: {e}. Verifica la IP, el puerto y que la depuración inalámbrica esté activa."),
                    false,
                ))
            }
            Ok(Ok(tcp)) => tcp,
        };

        let transport = MaybeTls::plain(tcp);
        let connect_result = {
            let key = match self.key.as_mut() {
                Some(k) => k,
                None => return Err(("La clave ADB no está disponible".to_string(), false)),
            };
            let fut = Connection::connect_tls(
                transport,
                &mut *key,
                HostBanner::default(),
                ConnectionConfig::new(),
                &tls,
            );
            tokio::time::timeout(HANDSHAKE_TIMEOUT, fut).await
        };

        let conn = match connect_result {
            Err(_) => {
                return Err((
                    format!(
                        "Tiempo de espera agotado en el handshake ADB con {host}:{port}. Verifica que la depuración inalámbrica esté activa y acepta el aviso si aparece."
                    ),
                    false,
                ))
            }
            Ok(Err(e)) => {
                let retry = matches!(
                    &e,
                    libadb::Error::Auth(AuthError::TlsKeyNotTrusted)
                        | libadb::Error::Auth(AuthError::TlsClosedBeforeConnect)
                );
                let msg = match &e {
                    libadb::Error::Auth(AuthError::TlsKeyNotTrusted) => format!(
                        "El dispositivo {host}:{port} no confía en esta clave ADB. Empareja el dispositivo con el código de 6 dígitos."
                    ),
                    libadb::Error::Auth(AuthError::TlsClosedBeforeConnect) => format!(
                        "El dispositivo cerró la conexión TLS antes de completar el handshake ({host}:{port}). Si acabas de emparejar, reintenta; si no, empareja o autoriza la clave."
                    ),
                    _ => format!("Error ADB conectando a {host}:{port}: {e}"),
                };
                return Err((msg, retry));
            }
            Ok(Ok(conn)) => conn,
        };

        let banner = String::from_utf8_lossy(conn.device_banner()).to_string();
        let info = ConnectedInfo {
            host: host.to_string(),
            port,
            banner,
        };
        self.conn = Some(conn);
        self.connected = Some(info.clone());
        Ok(info)
    }

    async fn connect_with_retry(
        &mut self,
        host: &str,
        port: u16,
        attempts: u32,
    ) -> Result<ConnectedInfo, String> {
        let mut last_error = String::new();
        for attempt in 0..attempts.max(1) {
            match self.try_connect(host, port).await {
                Ok(info) => return Ok(info),
                Err((msg, retryable)) => {
                    last_error = msg;
                    if !retryable || attempt + 1 >= attempts {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(700)).await;
                }
            }
        }
        Err(last_error)
    }

    async fn shell_output(&mut self, command: &str) -> Result<String, String> {
        let conn = self
            .conn
            .as_mut()
            .ok_or_else(|| "No hay dispositivo conectado".to_string())?;
        let mut rx = vec![0u8; 64 * 1024];
        let out = shell_v2::exec(conn, command, &mut rx)
            .await
            .map_err(|e| format!("Error ADB: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        let mut text = stdout;
        if !stderr.trim().is_empty() {
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(&stderr);
        }
        if out.exit_code != 0 && text.trim().is_empty() {
            return Err(format!("El comando terminó con código {}", out.exit_code));
        }
        Ok(text)
    }

    async fn tcpip(&mut self, port: u16) -> Result<String, String> {
        let destination = format!("tcpip:{port}\0");
        let result = {
            let conn = self
                .conn
                .as_mut()
                .ok_or_else(|| "No hay dispositivo conectado".to_string())?;
            let fut = async {
                let mut ch = conn
                    .open(destination.as_bytes())
                    .await
                    .map_err(|e| format!("Error ADB abriendo el servicio tcpip: {e}"))?;
                let mut output = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    match tokio::time::timeout(Duration::from_millis(1500), ch.read(&mut buf)).await
                    {
                        Err(_) => break,
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => {
                            output.extend_from_slice(&buf[..n]);
                            if output.len() > 4096 {
                                break;
                            }
                        }
                        Ok(Err(libadb::Error::ChannelClosed))
                        | Ok(Err(libadb::Error::Disconnected)) => break,
                        Ok(Err(e)) => {
                            if output.is_empty() {
                                return Err(format!("Error ADB leyendo la respuesta de tcpip: {e}"));
                            }
                            break;
                        }
                    }
                }
                Ok::<String, String>(String::from_utf8_lossy(&output).trim().to_string())
            };
            tokio::time::timeout(Duration::from_secs(8), fut).await
        };

        let text = match result {
            Err(_) => "Solicitud TCP/IP enviada; el dispositivo puede tardar unos segundos en reiniciar adbd.".to_string(),
            Ok(Err(e)) => return Err(e),
            Ok(Ok(text)) => {
                if text.is_empty() {
                    format!("TCP/IP {port} activado.")
                } else {
                    text
                }
            }
        };

        // `tcpip` restarts adbd, so the current wireless/TLS session is gone.
        self.conn = None;
        self.connected = None;
        Ok(text)
    }

    async fn list_packages(&mut self) -> Result<Vec<PackageInfo>, String> {
        if self.conn.is_none() {
            return Err("No hay dispositivo conectado".to_string());
        }
        let all = parse_packages(&self.shell_output("pm list packages").await?);
        let system_set: HashSet<String> =
            parse_packages(&self.shell_output("pm list packages -s").await?)
                .into_iter()
                .collect();
        let disabled_set: HashSet<String> =
            parse_packages(&self.shell_output("pm list packages -d").await?)
                .into_iter()
                .collect();

        let mut packages: Vec<PackageInfo> = all
            .into_iter()
            .map(|name| PackageInfo {
                system: system_set.contains(&name),
                disabled: disabled_set.contains(&name),
                name,
            })
            .collect();
        packages.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(packages)
    }
}

#[derive(Clone)]
struct AppState {
    core: Arc<tokio::sync::Mutex<Core>>,
    #[cfg(target_os = "android")]
    native: native::NativeBridge<tauri::Wry>,
    notification_active: Arc<AtomicBool>,
}

#[cfg(target_os = "android")]
mod native {
    use serde::de::DeserializeOwned;
    use serde::Serialize;
    use tauri::plugin::{Builder, PluginHandle, TauriPlugin};
    use tauri::{Manager, Runtime};

    pub struct NativeBridge<R: Runtime>(PluginHandle<R>);

    impl<R: Runtime> Clone for NativeBridge<R> {
        fn clone(&self) -> Self {
            Self(self.0.clone())
        }
    }

    impl<R: Runtime> NativeBridge<R> {
        pub async fn call<T: DeserializeOwned>(
            &self,
            command: &str,
            payload: serde_json::Value,
        ) -> Result<T, String> {
            self.0
                .run_mobile_plugin_async(command, payload)
                .await
                .map_err(|e| format!("Error del plugin nativo Android: {e}"))
        }
    }

    pub fn init<R: Runtime>() -> TauriPlugin<R> {
        Builder::new("adb-native")
            .setup(|app, api| {
                let handle = api.register_android_plugin(
                    "com.breniak19.adbcontrol",
                    "AdbNativePlugin",
                )?;
                app.manage(NativeBridge(handle));
                Ok(())
            })
            .build()
    }
}

#[cfg(not(target_os = "android"))]
mod native {
    use tauri::plugin::{Builder, TauriPlugin};
    use tauri::Runtime;

    #[derive(Clone)]
    pub struct NativeBridge;

    pub fn init<R: Runtime>() -> TauriPlugin<R> {
        Builder::new("adb-native").build()
    }
}

fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() > 2 {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

fn parse_meminfo(output: &str) -> Result<MemoryInfo, String> {
    let mut total_kb: Option<f64> = None;
    let mut available_kb: Option<f64> = None;
    let mut free_kb = 0.0f64;
    let mut buffers_kb = 0.0f64;
    let mut cached_kb = 0.0f64;
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        let key = match parts.next() {
            Some(key) => key,
            None => continue,
        };
        let value = match parts.next().and_then(|v| v.parse::<f64>().ok()) {
            Some(value) => value,
            None => continue,
        };
        match key {
            "MemTotal:" => total_kb = Some(value),
            "MemAvailable:" => available_kb = Some(value),
            "MemFree:" => free_kb = value,
            "Buffers:" => buffers_kb = value,
            "Cached:" => cached_kb = value,
            _ => {}
        }
    }
    let total_kb = total_kb.ok_or_else(|| "No se encontró MemTotal en /proc/meminfo".to_string())?;
    if total_kb <= 0.0 {
        return Err("Valor de MemTotal inválido en /proc/meminfo".to_string());
    }
    let available_kb = available_kb
        .unwrap_or(free_kb + buffers_kb + cached_kb)
        .clamp(0.0, total_kb);
    let used_kb = (total_kb - available_kb).max(0.0);
    let round1 = |value: f64| (value * 10.0).round() / 10.0;
    let total_mb = round1(total_kb / 1024.0);
    let used_mb = round1(used_kb / 1024.0);
    let available_mb = round1(available_kb / 1024.0);
    let percent = round1((used_kb / total_kb) * 100.0);
    Ok(MemoryInfo {
        total_mb,
        used_mb,
        available_mb,
        percent,
    })
}

fn parse_packages(output: &str) -> Vec<String> {
    let mut list: Vec<String> = output
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("package:")
                .map(|name| name.trim().to_string())
        })
        .filter(|name| !name.is_empty())
        .collect();
    list.sort();
    list.dedup();
    list
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn ensure_permissions(state: &AppState) -> Result<PermissionResult, String> {
    #[cfg(target_os = "android")]
    {
        let result: PermissionResult = state
            .native
            .call("ensurePermissions", serde_json::json!({}))
            .await?;
        Ok(result)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = state;
        Ok(PermissionResult {
            notifications: false,
            nearby: false,
            all: false,
        })
    }
}

async fn discover_services(state: &AppState) -> Result<DiscoveryResult, String> {
    #[cfg(target_os = "android")]
    {
        let result: DiscoveryResult = state
            .native
            .call("discover", serde_json::json!({}))
            .await?;
        Ok(result)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = state;
        Err("El descubrimiento mDNS solo está disponible en Android.".to_string())
    }
}

async fn discover_with_permissions(state: &AppState) -> Result<DiscoveryResult, String> {
    #[cfg(target_os = "android")]
    {
        let perms = ensure_permissions(state).await?;
        match discover_services(state).await {
            Ok(result) => {
                if result.pairing.is_empty()
                    && result.connect.is_empty()
                    && !perms.nearby
                {
                    Err(
                        "No se encontraron dispositivos y falta el permiso de dispositivos cercanos. Concede el permiso e inténtalo de nuevo."
                            .to_string(),
                    )
                } else {
                    Ok(result)
                }
            }
            Err(e) => {
                if !perms.nearby {
                    Err(format!(
                        "Concede el permiso de dispositivos cercanos para buscar dispositivos ADB ({e})."
                    ))
                } else {
                    Err(e)
                }
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = state;
        Err("El descubrimiento mDNS solo está disponible en Android.".to_string())
    }
}

async fn update_notification(state: &AppState, title: &str, text: &str, show_tcpip: bool) {
    #[cfg(target_os = "android")]
    {
        if state.notification_active.load(Ordering::SeqCst) {
            let payload = serde_json::json!({
                "title": title,
                "text": text,
                "showTcpip": show_tcpip,
            });
            let _: Result<serde_json::Value, String> = state.native.call("updateNotification", payload).await;
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (state, title, text, show_tcpip);
    }
}

async fn stop_notification_internal(state: &AppState) -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        if state.notification_active.load(Ordering::SeqCst) {
            let payload = serde_json::json!({});
            let _: Result<serde_json::Value, String> = state.native.call("stopPairingMode", payload).await;
        }
        state.notification_active.store(false, Ordering::SeqCst);
        Ok(())
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = state;
        Ok(())
    }
}

fn emit_event(app: &AppHandle, event: NativeEvent) {
    let _ = app.emit("adb-native", event);
}

fn pairing_candidates(discovery: &DiscoveryResult) -> Vec<DiscoveredService> {
    let mut scored: Vec<(i32, DiscoveredService)> = discovery
        .pairing
        .iter()
        .filter(|s| !s.host.is_empty() && s.port != 0)
        .cloned()
        .map(|p| {
            let mut score = 0;
            for c in &discovery.connect {
                if c.host == p.host {
                    if c.name == p.name {
                        score += 20;
                    } else if !c.name.is_empty()
                        && (p.name.starts_with(&c.name) || c.name.starts_with(&p.name))
                    {
                        score += 12;
                    } else {
                        score += 3;
                    }
                }
            }
            if p.name.to_lowercase().starts_with("adb-") {
                score += 2;
            }
            (score, p)
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0));
    let mut out: Vec<DiscoveredService> = Vec::new();
    for (_, candidate) in scored {
        if !out
            .iter()
            .any(|s| s.host == candidate.host && s.port == candidate.port)
        {
            out.push(candidate);
        }
    }
    out
}

fn select_connect_target(
    services: &[DiscoveredService],
    guid: &str,
    pair_host: &str,
) -> Option<DiscoveredService> {
    let guid_lower = guid.to_lowercase();
    let mut scored: Vec<(i32, &DiscoveredService)> = services
        .iter()
        .filter(|s| !s.host.is_empty() && s.port != 0)
        .map(|s| {
            let mut score = 0;
            let name_lower = s.name.to_lowercase();
            if !guid_lower.is_empty() {
                if name_lower == guid_lower {
                    score += 100;
                } else if name_lower.contains(&guid_lower)
                    || (!name_lower.is_empty() && guid_lower.contains(&name_lower))
                {
                    score += 60;
                }
            }
            if s.host == pair_host {
                score += 30;
            }
            (score, s)
        })
        .filter(|(score, _)| *score > 0)
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0));
    scored.into_iter().next().map(|(_, s)| s.clone())
}

async fn auto_connect_after_pair(
    state: &AppState,
    guid: &str,
    pair_host: &str,
    known: Option<&DiscoveryResult>,
) -> (bool, Option<ConnectedInfo>, String) {
    let mut target = known.and_then(|d| select_connect_target(&d.connect, guid, pair_host));
    if target.is_none() {
        if let Ok(fresh) = discover_services(state).await {
            target = select_connect_target(&fresh.connect, guid, pair_host);
        }
    }
    let Some(target) = target else {
        return (
            false,
            None,
            "Emparejamiento completado, pero no se encontró el puerto de conexión _adb-tls-connect._tcp. Pulsa «Buscar dispositivos» y conecta desde Inalámbrico.".to_string(),
        );
    };
    let connect_result = {
        let mut core = state.core.lock().await;
        core.connect_with_retry(&target.host, target.port, 4).await
    };
    match connect_result {
        Ok(info) => {
            let msg = format!("Emparejado y conectado a {}:{}", info.host, info.port);
            (true, Some(info), msg)
        }
        Err(e) => (
            false,
            None,
            format!(
                "Emparejado, pero no se pudo conectar automáticamente a {}:{}: {}",
                target.host, target.port, e
            ),
        ),
    }
}

fn take_inbox_message(path: &Path) -> Option<InboxMessage> {
    let raw = fs::read_to_string(path).ok()?;
    let _ = fs::remove_file(path);
    serde_json::from_str::<InboxMessage>(&raw).ok()
}

async fn handle_inbox_pair(state: &AppState, app: &AppHandle, code: String) {
    let code = code.trim().to_string();
    emit_event(
        app,
        NativeEvent {
            stage: "pairing".to_string(),
            message: "Código recibido. Buscando dispositivo de emparejamiento…".to_string(),
            connected: false,
            host: None,
            port: None,
            guid: None,
        },
    );
    update_notification(
        state,
        "Emparejando ADB",
        "Código recibido. Buscando _adb-tls-pairing._tcp…",
        false,
    )
    .await;

    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        let msg = "Código inválido: deben ser exactamente 6 dígitos.".to_string();
        emit_event(
            app,
            NativeEvent {
                stage: "error".to_string(),
                message: msg.clone(),
                connected: false,
                host: None,
                port: None,
                guid: None,
            },
        );
        update_notification(
            state,
            "Emparejamiento ADB",
            &format!("{msg} Toca «Introducir código» e inténtalo de nuevo."),
            false,
        )
        .await;
        return;
    }

    let discovery = match discover_with_permissions(state).await {
        Ok(d) => d,
        Err(e) => {
            emit_event(
                app,
                NativeEvent {
                    stage: "error".to_string(),
                    message: e.clone(),
                    connected: false,
                    host: None,
                    port: None,
                    guid: None,
                },
            );
            update_notification(
                state,
                "Emparejamiento ADB",
                &format!("{e} Toca «Introducir código» para reintentar."),
                false,
            )
            .await;
            return;
        }
    };

    let candidates = pairing_candidates(&discovery);
    if candidates.is_empty() {
        let msg = "No se encontró ningún servicio _adb-tls-pairing._tcp. Abre «Emparejar dispositivo con código» en Depuración inalámbrica y vuelve a intentarlo.".to_string();
        emit_event(
            app,
            NativeEvent {
                stage: "error".to_string(),
                message: msg.clone(),
                connected: false,
                host: None,
                port: None,
                guid: None,
            },
        );
        update_notification(
            state,
            "Emparejamiento ADB",
            &format!("{msg} Toca «Introducir código» para reintentar."),
            false,
        )
        .await;
        return;
    }

    let mut first_error: Option<String> = None;
    let mut paired: Option<(String, String)> = None;
    for (index, candidate) in candidates.iter().take(5).enumerate() {
        if index > 0 {
            update_notification(
                state,
                "Emparejando ADB",
                &format!("Probando con {}:{}…", candidate.host, candidate.port),
                false,
            )
            .await;
        }
        let result = {
            let mut core = state.core.lock().await;
            core.pair_only(&candidate.host, candidate.port, &code).await
        };
        match result {
            Ok(guid) => {
                paired = Some((guid, candidate.host.clone()));
                break;
            }
            Err(e) => {
                if first_error.is_none() {
                    first_error = Some(e);
                }
            }
        }
    }

    let Some((guid, pair_host)) = paired else {
        let msg = first_error.unwrap_or_else(|| "No se pudo emparejar.".to_string());
        emit_event(
            app,
            NativeEvent {
                stage: "error".to_string(),
                message: msg.clone(),
                connected: false,
                host: None,
                port: None,
                guid: None,
            },
        );
        update_notification(
            state,
            "Emparejamiento ADB",
            &format!("{msg} Toca «Introducir código» para reintentar."),
            false,
        )
        .await;
        return;
    };

    update_notification(
        state,
        "Emparejando ADB",
        "Emparejado. Conectando al puerto _adb-tls-connect._tcp…",
        false,
    )
    .await;

    let (connected, info, message) =
        auto_connect_after_pair(state, &guid, &pair_host, Some(&discovery)).await;
    if connected {
        if let Some(info) = info {
            emit_event(
                app,
                NativeEvent {
                    stage: "paired".to_string(),
                    message: message.clone(),
                    connected: true,
                    host: Some(info.host.clone()),
                    port: Some(info.port),
                    guid: Some(guid),
                },
            );
            update_notification(
                state,
                "ADB conectado",
                &format!(
                    "Emparejado y conectado a {}:{}. Pulsa «Activar TCP/IP 5555» si lo necesitas.",
                    info.host, info.port
                ),
                true,
            )
            .await;
        }
    } else {
        emit_event(
            app,
            NativeEvent {
                stage: "paired".to_string(),
                message: message.clone(),
                connected: false,
                host: None,
                port: None,
                guid: Some(guid),
            },
        );
        update_notification(
            state,
            "Emparejamiento ADB",
            &format!("{message} Toca «Introducir código» para reintentar."),
            false,
        )
        .await;
    }
}

async fn handle_inbox_tcpip(state: &AppState, app: &AppHandle) {
    let previous_host = {
        let core = state.core.lock().await;
        core.connected.as_ref().map(|c| c.host.clone())
    };
    let result = {
        let mut core = state.core.lock().await;
        core.tcpip(5555).await
    };
    match result {
        Ok(message) => {
            emit_event(
                app,
                NativeEvent {
                    stage: "tcpip".to_string(),
                    message: message.clone(),
                    connected: false,
                    host: previous_host,
                    port: Some(5555),
                    guid: None,
                },
            );
            update_notification(
                state,
                "ADB Control",
                &format!("TCP/IP 5555 activado. {message}"),
                false,
            )
            .await;
        }
        Err(e) => {
            emit_event(
                app,
                NativeEvent {
                    stage: "error".to_string(),
                    message: e.clone(),
                    connected: false,
                    host: previous_host,
                    port: Some(5555),
                    guid: None,
                },
            );
            update_notification(
                state,
                "ADB Control",
                &format!("No se pudo activar TCP/IP 5555: {e}"),
                true,
            )
            .await;
        }
    }
}

async fn resolve_inbox_path(state: &AppState, fallback: PathBuf) -> PathBuf {
    #[cfg(target_os = "android")]
    {
        for _ in 0..10 {
            match state.native.call::<String>("getInboxPath", serde_json::json!({})).await {
                Ok(path) if !path.trim().is_empty() => return PathBuf::from(path),
                _ => {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = state;
    }
    fallback
}

async fn inbox_loop(state: AppState, app: AppHandle, fallback_path: PathBuf) {
    let inbox_path = resolve_inbox_path(&state, fallback_path).await;
    loop {
        tokio::time::sleep(Duration::from_millis(350)).await;
        let Some(message) = take_inbox_message(&inbox_path) else {
            continue;
        };
        let now = now_ms();
        let timestamp = message.ts.unwrap_or(now);
        match message.action.as_str() {
            "pair" => {
                if now.saturating_sub(timestamp) > 120_000 {
                    continue;
                }
                let code = message.code.unwrap_or_default();
                handle_inbox_pair(&state, &app, code).await;
            }
            "tcpip" => {
                if now.saturating_sub(timestamp) > 900_000 {
                    continue;
                }
                handle_inbox_tcpip(&state, &app).await;
            }
            "stop" => {
                let _ = stop_notification_internal(&state).await;
                emit_event(
                    &app,
                    NativeEvent {
                        stage: "stopped".to_string(),
                        message: "Modo notificación desactivado.".to_string(),
                        connected: false,
                        host: None,
                        port: None,
                        guid: None,
                    },
                );
            }
            _ => {}
        }
    }
}

#[tauri::command]
async fn adb_pair(
    state: State<'_, AppState>,
    host: String,
    port: u16,
    code: String,
) -> Result<PairOutcome, String> {
    let host = normalize_host(&host);
    let code = code.trim().to_string();
    if host.is_empty() || port == 0 {
        return Err("Completa la IP y el puerto de emparejamiento".to_string());
    }
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return Err("El código de emparejamiento debe tener 6 dígitos".to_string());
    }

    let result = {
        let mut core = state.core.lock().await;
        core.pair_only(&host, port, &code).await
    };
    let guid = result?;

    let (connected, info, message) =
        auto_connect_after_pair(&state, &guid, &host, None).await;
    Ok(PairOutcome {
        guid,
        connected,
        host: info.as_ref().map(|i| i.host.clone()),
        port: info.as_ref().map(|i| i.port),
        message,
    })
}

#[tauri::command]
async fn adb_connect(
    state: State<'_, AppState>,
    host: String,
    port: u16,
) -> Result<String, String> {
    let host = normalize_host(&host);
    if host.is_empty() {
        return Err("Ingresa la IP o host del dispositivo".to_string());
    }
    if port == 0 {
        return Err("Ingresa un puerto válido".to_string());
    }
    let result = {
        let mut core = state.core.lock().await;
        core.connect_with_retry(&host, port, 1).await
    };
    let info = result?;
    Ok(format!("Conectado a {}:{}", info.host, info.port))
}

#[tauri::command]
async fn adb_disconnect(state: State<'_, AppState>) -> Result<(), String> {
    let mut core = state.core.lock().await;
    core.conn = None;
    core.connected = None;
    Ok(())
}

#[tauri::command]
async fn adb_shell(state: State<'_, AppState>, command: String) -> Result<String, String> {
    let command = command.trim().to_string();
    if command.is_empty() {
        return Err("Comando vacío".to_string());
    }
    let mut core = state.core.lock().await;
    core.shell_output(&command).await
}

#[tauri::command]
async fn adb_list_packages(state: State<'_, AppState>) -> Result<Vec<PackageInfo>, String> {
    let mut core = state.core.lock().await;
    core.list_packages().await
}

#[tauri::command]
async fn adb_local_apps(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    #[cfg(target_os = "android")]
    {
        state
            .native
            .call::<serde_json::Value>("getLocalApps", serde_json::json!({}))
            .await
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = state;
        Ok(serde_json::json!({}))
    }
}

#[tauri::command]
async fn adb_open_url(state: State<'_, AppState>, url: String) -> Result<(), String> {
    let url = url.trim().to_string();
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return Err("URL inválida".to_string());
    }
    #[cfg(target_os = "android")]
    {
        let _: serde_json::Value = state
            .native
            .call("openExternalUrl", serde_json::json!({ "url": url }))
            .await?;
        Ok(())
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (state, url);
        Err("Abrir el navegador solo está disponible en Android.".to_string())
    }
}

#[tauri::command]
async fn get_memory_info(state: State<'_, AppState>) -> Result<MemoryInfo, String> {
    let mut core = state.core.lock().await;
    let output = core.shell_output("cat /proc/meminfo").await?;
    parse_meminfo(&output)
}

#[tauri::command]
async fn adb_discover(state: State<'_, AppState>) -> Result<DiscoveryResult, String> {
    discover_with_permissions(&state).await
}

#[tauri::command]
async fn adb_start_notification(
    state: State<'_, AppState>,
) -> Result<StartNotificationResult, String> {
    #[cfg(target_os = "android")]
    {
        let perms = ensure_permissions(&state).await?;
        if !perms.notifications {
            return Err(
                "Permiso de notificaciones denegado. Actívalo en los ajustes de la app para usar el modo notificación."
                    .to_string(),
            );
        }
        if !perms.nearby {
            return Err(
                "Permiso de dispositivos cercanos denegado. Actívalo para detectar _adb-tls-pairing._tcp."
                    .to_string(),
            );
        }
        let payload = serde_json::json!({});
        let value: serde_json::Value = state.native.call("startPairingMode", payload).await?;
        if value
            .get("active")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            state.notification_active.store(true, Ordering::SeqCst);
            Ok(StartNotificationResult {
                active: true,
                message: "Modo notificación activo. Abre Ajustes › Depuración inalámbrica › Emparejar dispositivo con código, toca la notificación y escribe el código de 6 dígitos.".to_string(),
            })
        } else {
            Err("No se pudo iniciar el modo notificación".to_string())
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = state;
        Err("El modo notificación solo está disponible en Android.".to_string())
    }
}

#[tauri::command]
async fn adb_stop_notification(state: State<'_, AppState>) -> Result<(), String> {
    stop_notification_internal(&state).await
}

#[tauri::command]
async fn adb_get_state(state: State<'_, AppState>) -> Result<AppStatus, String> {
    let core = state.core.lock().await;
    let (connected, host, port, banner) = match &core.connected {
        Some(info) => (
            true,
            Some(info.host.clone()),
            Some(info.port),
            Some(info.banner.clone()),
        ),
        None => (false, None, None, None),
    };
    Ok(AppStatus {
        connected,
        host,
        port,
        banner,
        notification_active: state.notification_active.load(Ordering::SeqCst),
    })
}

#[tauri::command]
async fn adb_tcpip(state: State<'_, AppState>, port: Option<u16>) -> Result<String, String> {
    let port = port.unwrap_or(5555);
    let mut core = state.core.lock().await;
    core.tcpip(port).await
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(native::init())
        .setup(|app| {
            // En Android `app_data_dir()` puede apuntar a la raíz del paquete
            // (no escribible) o a una ruta de otro usuario. Por eso se prueban
            // varios directorios y además se piden las rutas reales a Kotlin
            // (`context.filesDir` y `context.cacheDir`) al cargar la clave.
            let mut dirs: Vec<PathBuf> = Vec::new();
            if let Ok(data) = app.path().app_data_dir() {
                dirs.push(data.join("files"));
            }
            if let Ok(cache) = app.path().app_cache_dir() {
                dirs.push(cache);
            }
            dirs.push(std::env::temp_dir());

            let mut fallback_inbox_path: Option<PathBuf> = None;
            for dir in &dirs {
                match fs::create_dir_all(dir) {
                    Ok(()) => {
                        if fallback_inbox_path.is_none() {
                            fallback_inbox_path = Some(dir.join(INBOX_FILE));
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "[ADB Control] No se pudo crear el directorio {}: {e}",
                            dir.display()
                        );
                    }
                }
            }
            let fallback_inbox_path = fallback_inbox_path
                .unwrap_or_else(|| std::env::temp_dir().join(INBOX_FILE));

            #[cfg(target_os = "android")]
            let native_bridge = app
                .state::<native::NativeBridge<tauri::Wry>>()
                .inner()
                .clone();

            let mut core = Core::new(dirs);
            #[cfg(target_os = "android")]
            {
                core.native = Some(native_bridge.clone());
            }

            let state = AppState {
                core: Arc::new(tokio::sync::Mutex::new(core)),
                #[cfg(target_os = "android")]
                native: native_bridge,
                notification_active: Arc::new(AtomicBool::new(false)),
            };
            app.manage(state.clone());

            let app_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                inbox_loop(state, app_handle, fallback_inbox_path).await;
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            adb_pair,
            adb_connect,
            adb_disconnect,
            adb_shell,
            adb_list_packages,
            adb_local_apps,
            adb_open_url,
            get_memory_info,
            adb_discover,
            adb_start_notification,
            adb_stop_notification,
            adb_get_state,
            adb_tcpip
        ])
        .run(tauri::generate_context!())
        .expect("error al iniciar ADB Control");
}
