//! C ABI of the device side of the Moltis iroh tunnel.
//!
//! Every function returns a JSON string allocated by Rust, shaped as
//! `{"ok":true,...}` or `{"ok":false,"error":"..."}`. Release it with
//! [`moltis_tunnel_free`]. Calls block until done: run them off the UI thread.

use std::{
    ffi::{CStr, CString, c_char},
    path::Path,
    sync::{Arc, OnceLock},
};

use {
    moltis_iroh_tunnel::client::Client,
    serde_json::{Value, json},
    tokio::runtime::Runtime,
};

static RUNTIME: OnceLock<Runtime> = OnceLock::new();
static CLIENT: OnceLock<Arc<Client>> = OnceLock::new();

fn runtime() -> Result<&'static Runtime, String> {
    if let Some(runtime) = RUNTIME.get() {
        return Ok(runtime);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|err| format!("tunnel runtime: {err}"))?;
    Ok(RUNTIME.get_or_init(|| runtime))
}

fn client() -> Result<&'static Arc<Client>, String> {
    CLIENT
        .get()
        .ok_or_else(|| "call moltis_tunnel_start first".to_string())
}

fn to_c(value: Value) -> *mut c_char {
    let text = value.to_string();
    match CString::new(text) {
        Ok(text) => text.into_raw(),
        Err(_) => CString::from(c"{\"ok\":false,\"error\":\"invalid answer\"}").into_raw(),
    }
}

fn answer(result: Result<Value, String>) -> *mut c_char {
    to_c(match result {
        Ok(Value::Object(mut map)) => {
            map.insert("ok".into(), Value::Bool(true));
            Value::Object(map)
        },
        Ok(other) => json!({ "ok": true, "value": other }),
        Err(error) => json!({ "ok": false, "error": error }),
    })
}

/// Reads a C string argument.
///
/// # Safety
/// `ptr` must be null or point to a NUL-terminated string valid for the call.
unsafe fn arg(ptr: *const c_char, name: &str) -> Result<String, String> {
    if ptr.is_null() {
        return Err(format!("missing {name}"));
    }
    // SAFETY: the caller guarantees a valid NUL-terminated string.
    let text = unsafe { CStr::from_ptr(ptr) };
    text.to_str()
        .map(str::to_owned)
        .map_err(|_| format!("{name} is not UTF-8"))
}

/// Starts the device endpoint, keeping its identity in `data_dir`.
///
/// # Safety
/// `data_dir` must be a valid NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn moltis_tunnel_start(data_dir: *const c_char) -> *mut c_char {
    // SAFETY: forwarded caller guarantee.
    let dir = unsafe { arg(data_dir, "data_dir") };
    answer(dir.and_then(|dir| {
        if let Some(client) = CLIENT.get() {
            return Ok(json!({ "device_id": client.device_id() }));
        }
        let started = runtime()?
            .block_on(Client::start(Path::new(&dir)))
            .map_err(|err| err.to_string())?;
        let client = CLIENT.get_or_init(|| started);
        Ok(json!({ "device_id": client.device_id() }))
    }))
}

/// Pairs with a gateway from a scanned pairing code.
///
/// # Safety
/// Both arguments must be valid NUL-terminated UTF-8 strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn moltis_tunnel_pair(
    code: *const c_char,
    device_name: *const c_char,
) -> *mut c_char {
    // SAFETY: forwarded caller guarantee.
    let inputs =
        unsafe { arg(code, "code").and_then(|code| Ok((code, arg(device_name, "device_name")?))) };
    answer(inputs.and_then(|(code, name)| {
        let client = client()?;
        let paired = runtime()?
            .block_on(client.pair(&code, &name))
            .map_err(|err| err.to_string())?;
        Ok(json!({ "server": paired.server, "access_key": paired.access_key }))
    }))
}

/// Lists the gateways this device is paired with.
#[unsafe(no_mangle)]
pub extern "C" fn moltis_tunnel_servers() -> *mut c_char {
    answer(client().and_then(|client| {
        let servers = client.servers().map_err(|err| err.to_string())?;
        Ok(json!({ "servers": servers }))
    }))
}

/// Starts forwarding a loopback port to a paired gateway; returns the port.
/// `preferred_port` is tried first (0 for any free port).
///
/// # Safety
/// `server_id` must be a valid NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn moltis_tunnel_forward(
    server_id: *const c_char,
    preferred_port: u16,
) -> *mut c_char {
    // SAFETY: forwarded caller guarantee.
    let id = unsafe { arg(server_id, "server_id") };
    answer(id.and_then(|id| {
        let client = client()?;
        let port = runtime()?
            .block_on(client.forward(&id, Some(preferred_port)))
            .map_err(|err| err.to_string())?;
        Ok(json!({ "port": port }))
    }))
}

/// Forgets a paired gateway on this device.
///
/// # Safety
/// `server_id` must be a valid NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn moltis_tunnel_forget(server_id: *const c_char) -> *mut c_char {
    // SAFETY: forwarded caller guarantee.
    let id = unsafe { arg(server_id, "server_id") };
    answer(id.and_then(|id| {
        client()?.forget(&id).map_err(|err| err.to_string())?;
        Ok(json!({}))
    }))
}

/// Frees a string returned by this library.
///
/// # Safety
/// `ptr` must come from this library and must not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn moltis_tunnel_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        // SAFETY: the pointer was created by `CString::into_raw` in this crate.
        drop(unsafe { CString::from_raw(ptr) });
    }
}
