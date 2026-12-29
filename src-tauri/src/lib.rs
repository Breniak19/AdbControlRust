use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use adb_client::{tcp::ADBTcpDevice, ADBDeviceExt};
use rand::rngs::SysRng;
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::PrivateKey;
use serde::Serialize;
use tauri::{AppHandle, Manager, State};

type SharedDevice = Arc<Mutex<Option<ADBTcpDevice>>>;

const TCP_CHECK_TIMEOUT: Duration = Duration::from_secs(8);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Serialize, Clone)]
struct PackageInfo {
    name: String,
    system: bool,
    disabled: bool,
}

fn adb_key_path(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("No se pudo obtener el directorio de datos: {e}"))?;
    fs::create_dir_all(&dir).map_err(|e| format!("No se pudo crear el directorio de datos: {e}"))?;
    let path = dir.join("adbkey");
    if !path.exists() {
        let mut rng = SysRng;
        let key = PrivateKey::new(&mut rng, 2048)
            .map_err(|e| format!("No se pudo generar la clave ADB: {e}"))?;
        let pem = key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| format!("No se pudo codificar la clave ADB: {e}"))?;
        fs::write(&path, pem.as_bytes())
            .map_err(|e| format!("No se pudo guardar la clave ADB: {e}"))?;
    }
    Ok(path)
}

fn resolve_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("Host inválido: {e}"))?;
    addrs
        .next()
        .ok_or_else(|| "No se pudo resolver el host".to_string())
}

fn connect_with_timeout(addr: SocketAddr, key_path: PathBuf) -> Result<ADBTcpDevice, String> {
    // Comprobación TCP rápida para no esperar al timeout del sistema si el host no responde.
    let probe = TcpStream::connect_timeout(&addr, TCP_CHECK_TIMEOUT)
        .map_err(|e| format!("No se pudo conectar a {addr}: {e}"))?;
    drop(probe);

    // El handshake ADB (auth RSA / TLS) puede quedarse esperando si el puerto no es ADB.
    // Lo ejecutamos en un hilo aparte con tiempo máximo de espera.
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let result = ADBTcpDevice::new_with_custom_private_key(addr, &key_path)
            .map_err(|e| format!("Error ADB: {e}"));
        let _ = tx.send(result);
    });

    match rx.recv_timeout(HANDSHAKE_TIMEOUT) {
        Ok(result) => result,
        Err(_) => Err(format!(
            "Tiempo de espera agotado conectando a {addr}. Verifica que la depuración ADB esté activa y que el dispositivo haya autorizado la conexión."
        )),
    }
}

fn shell_raw(device: &ADBTcpDevice, command: &str) -> Result<String, String> {
    let mut out = Vec::new();
    device
        .shell_command(command, Some(&mut out), None)
        .map_err(|e| format!("Error ADB: {e}"))?;
    Ok(String::from_utf8_lossy(&out).to_string())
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

#[tauri::command]
async fn adb_pair(host: String, port: u16, code: String) -> Result<String, String> {
    let host = host.trim();
    if host.is_empty() || port == 0 {
        return Err("Completa la IP y el puerto de emparejamiento".to_string());
    }
    if code.trim().len() != 6 || !code.trim().chars().all(|c| c.is_ascii_digit()) {
        return Err("El código de emparejamiento debe tener 6 dígitos".to_string());
    }
    Err("El emparejamiento inalámbrico (SPAKE2/TLS de Android 11+) aún no está implementado. Usa Depuración TCP/IP en el puerto 5555.".to_string())
}

#[tauri::command]
async fn adb_connect(
    app: AppHandle,
    state: State<'_, SharedDevice>,
    host: String,
    port: u16,
) -> Result<String, String> {
    let host = host.trim().to_string();
    if host.is_empty() {
        return Err("Ingresa la IP o host del dispositivo".to_string());
    }
    if port == 0 {
        return Err("Ingresa un puerto válido".to_string());
    }
    let key_path = adb_key_path(&app)?;
    let addr = resolve_addr(&host, port)?;
    let device = connect_with_timeout(addr, key_path)?;
    let mut guard = state
        .lock()
        .map_err(|_| "Estado de conexión bloqueado".to_string())?;
    *guard = Some(device);
    Ok(format!("Conectado a {host}:{port}"))
}

#[tauri::command]
async fn adb_disconnect(state: State<'_, SharedDevice>) -> Result<(), String> {
    let mut guard = state
        .lock()
        .map_err(|_| "Estado de conexión bloqueado".to_string())?;
    *guard = None;
    Ok(())
}

#[tauri::command]
async fn adb_shell(
    state: State<'_, SharedDevice>,
    command: String,
) -> Result<String, String> {
    let command = command.trim().to_string();
    if command.is_empty() {
        return Err("Comando vacío".to_string());
    }
    let guard = state
        .lock()
        .map_err(|_| "Estado de conexión bloqueado".to_string())?;
    let device = guard
        .as_ref()
        .ok_or_else(|| "No hay dispositivo conectado".to_string())?;
    shell_raw(device, &command)
}

#[tauri::command]
async fn adb_list_packages(
    state: State<'_, SharedDevice>,
) -> Result<Vec<PackageInfo>, String> {
    let guard = state
        .lock()
        .map_err(|_| "Estado de conexión bloqueado".to_string())?;
    let device = guard
        .as_ref()
        .ok_or_else(|| "No hay dispositivo conectado".to_string())?;

    let all = parse_packages(&shell_raw(device, "pm list packages")?);
    let system_set: HashSet<String> = parse_packages(&shell_raw(device, "pm list packages -s")?)
        .into_iter()
        .collect();
    let disabled_set: HashSet<String> = parse_packages(&shell_raw(device, "pm list packages -d")?)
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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let device: SharedDevice = Arc::new(Mutex::new(None));
    tauri::Builder::default()
        .manage(device)
        .invoke_handler(tauri::generate_handler![
            adb_pair,
            adb_connect,
            adb_disconnect,
            adb_shell,
            adb_list_packages
        ])
        .run(tauri::generate_context!())
        .expect("error al iniciar ADB Control");
}
