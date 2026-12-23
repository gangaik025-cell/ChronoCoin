//! Dynamic FFI loaders for `liboqs` (ML-DSA-65 / NIST FIPS 204) and `librandomx`
//! (RandomX light-mode 256 MiB cache + VM), matching `localchain/crypto.py` C ABI.

use std::ffi::{c_char, c_int, c_void, CString};
use std::path::PathBuf;

use crate::constants::{ML_DSA_65_MAX_SIG_BYTES, ML_DSA_65_PK_BYTES, ML_DSA_65_SK_BYTES};

fn candidate_lib_paths(stem: &str) -> Vec<PathBuf> {
    let ext = if cfg!(target_os = "macos") {
        "dylib"
    } else if cfg!(target_os = "windows") {
        "dll"
    } else {
        "so"
    };
    let filename = format!("lib{stem}.{ext}");
    let mut dirs = Vec::new();
    if let Ok(env_dir) = std::env::var("CHRONOCOIN_NATIVE_DIR") {
        dirs.push(PathBuf::from(env_dir));
    }
    dirs.push(PathBuf::from("../localchain/native"));
    dirs.push(PathBuf::from("localchain/native"));
    dirs.into_iter().map(|d| d.join(&filename)).collect()
}

fn dlopen_first(stem: &str) -> Result<(*mut c_void, PathBuf), String> {
    let candidates = candidate_lib_paths(stem);
    for path in &candidates {
        if path.exists() {
            let c_path = CString::new(path.to_string_lossy().as_bytes())
                .map_err(|_| "invalid library path".to_string())?;
            let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
            if !handle.is_null() {
                return Ok((handle, path.clone()));
            }
        }
    }
    Err(format!(
        "native library `{stem}` not found in {:?}",
        candidates.iter().map(|p| p.as_os_str()).collect::<Vec<_>>()
    ))
}

unsafe fn dlsym_fn<T: Copy>(handle: *mut c_void, name: &str) -> Result<T, String> {
    let c_name = CString::new(name).map_err(|_| format!("invalid symbol name {name}"))?;
    let ptr = libc::dlsym(handle, c_name.as_ptr());
    if ptr.is_null() {
        return Err(format!("missing symbol `{name}`"));
    }
    Ok(std::mem::transmute_copy::<*mut c_void, T>(&ptr))
}

/// Safe wrapper around `liboqs` `OQS_SIG` for NIST FIPS 204 **ML-DSA-65**.
pub struct MlDsa65 {
    handle: *mut c_void,
    sig_ptr: *mut c_void,
    fn_keypair: unsafe extern "C" fn(*mut c_void, *mut u8, *mut u8) -> c_int,
    fn_sign: unsafe extern "C" fn(*mut c_void, *mut u8, *mut usize, *const u8, usize, *const u8) -> c_int,
    fn_verify: unsafe extern "C" fn(*mut c_void, *const u8, usize, *const u8, usize, *const u8) -> c_int,
    fn_free: unsafe extern "C" fn(*mut c_void),
    pub lib_path: PathBuf,
}

impl MlDsa65 {
    pub fn load() -> Result<Self, String> {
        let (handle, lib_path) = dlopen_first("oqs")?;
        unsafe {
            let fn_enabled: unsafe extern "C" fn(*const c_char) -> c_int =
                dlsym_fn(handle, "OQS_SIG_alg_is_enabled")?;
            let alg = CString::new("ML-DSA-65").unwrap();
            if fn_enabled(alg.as_ptr()) != 1 {
                libc::dlclose(handle);
                return Err("ML-DSA-65 is not enabled in liboqs".to_string());
            }
            let fn_new: unsafe extern "C" fn(*const c_char) -> *mut c_void =
                dlsym_fn(handle, "OQS_SIG_new")?;
            let fn_keypair = dlsym_fn(handle, "OQS_SIG_keypair")?;
            let fn_sign = dlsym_fn(handle, "OQS_SIG_sign")?;
            let fn_verify = dlsym_fn(handle, "OQS_SIG_verify")?;
            let fn_free = dlsym_fn(handle, "OQS_SIG_free")?;

            let sig_ptr = fn_new(alg.as_ptr());
            if sig_ptr.is_null() {
                libc::dlclose(handle);
                return Err("OQS_SIG_new(ML-DSA-65) returned null".to_string());
            }
            Ok(Self {
                handle,
                sig_ptr,
                fn_keypair,
                fn_sign,
                fn_verify,
                fn_free,
                lib_path,
            })
        }
    }

    pub fn keypair(&self) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
        let mut pk = vec![0u8; ML_DSA_65_PK_BYTES];
        let mut sk = vec![0u8; ML_DSA_65_SK_BYTES];
        let rc = unsafe { (self.fn_keypair)(self.sig_ptr, pk.as_mut_ptr(), sk.as_mut_ptr()) };
        if rc != 0 {
            return Err("liboqs ML-DSA-65 keypair generation failed");
        }
        Ok((pk, sk))
    }

    pub fn sign(&self, message: &[u8], sk: &[u8]) -> Result<Vec<u8>, &'static str> {
        if sk.len() != ML_DSA_65_SK_BYTES {
            return Err("ERR_MALFORMED_SECRET_KEY: invalid ML-DSA-65 secret key length");
        }
        let mut sig = vec![0u8; ML_DSA_65_MAX_SIG_BYTES];
        let mut sig_len: usize = 0;
        let rc = unsafe {
            (self.fn_sign)(
                self.sig_ptr,
                sig.as_mut_ptr(),
                &mut sig_len,
                message.as_ptr(),
                message.len(),
                sk.as_ptr(),
            )
        };
        if rc != 0 {
            return Err("liboqs ML-DSA-65 signing failed");
        }
        sig.truncate(sig_len);
        Ok(sig)
    }

    pub fn verify(&self, pk: &[u8], message: &[u8], sig: &[u8]) -> Result<(), &'static str> {
        if pk.len() != ML_DSA_65_PK_BYTES {
            return Err("ERR_MALFORMED_PUBLIC_KEY: expected 1952B ML-DSA-65 key");
        }
        if sig.is_empty() || sig.len() > ML_DSA_65_MAX_SIG_BYTES {
            return Err("ERR_MALFORMED_SIGNATURE: invalid ML-DSA-65 signature length");
        }
        let rc = unsafe {
            (self.fn_verify)(
                self.sig_ptr,
                message.as_ptr(),
                message.len(),
                sig.as_ptr(),
                sig.len(),
                pk.as_ptr(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err("ERR_INVALID_SIGNATURE: ML-DSA-65 verification failed")
        }
    }
}

impl Drop for MlDsa65 {
    fn drop(&mut self) {
        unsafe {
            (self.fn_free)(self.sig_ptr);
            libc::dlclose(self.handle);
        }
    }
}

/// Safe wrapper around `librandomx` light-mode cache + VM with deterministic seed rotation.
pub struct RandomXLight {
    handle: *mut c_void,
    cache_ptr: *mut c_void,
    vm_ptr: *mut c_void,
    flags: c_int,
    active_seed: Vec<u8>,
    fn_init_cache: unsafe extern "C" fn(*mut c_void, *const u8, usize),
    fn_create_vm: unsafe extern "C" fn(c_int, *mut c_void, *mut c_void) -> *mut c_void,
    fn_calculate_hash: unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut u8),
    fn_destroy_vm: unsafe extern "C" fn(*mut c_void),
    fn_release_cache: unsafe extern "C" fn(*mut c_void),
    pub lib_path: PathBuf,
}

impl RandomXLight {
    pub fn load(initial_seed: &[u8]) -> Result<Self, String> {
        let (handle, lib_path) = dlopen_first("randomx")?;
        unsafe {
            let fn_get_flags: unsafe extern "C" fn() -> c_int =
                dlsym_fn(handle, "randomx_get_flags")?;
            let fn_alloc_cache: unsafe extern "C" fn(c_int) -> *mut c_void =
                dlsym_fn(handle, "randomx_alloc_cache")?;
            let fn_init_cache: unsafe extern "C" fn(*mut c_void, *const u8, usize) =
                dlsym_fn(handle, "randomx_init_cache")?;
            let fn_create_vm: unsafe extern "C" fn(c_int, *mut c_void, *mut c_void) -> *mut c_void =
                dlsym_fn(handle, "randomx_create_vm")?;
            let fn_calculate_hash = dlsym_fn(handle, "randomx_calculate_hash")?;
            let fn_destroy_vm = dlsym_fn(handle, "randomx_destroy_vm")?;
            let fn_release_cache: unsafe extern "C" fn(*mut c_void) =
                dlsym_fn(handle, "randomx_release_cache")?;

            let flags = fn_get_flags();
            let cache_ptr = fn_alloc_cache(flags);
            if cache_ptr.is_null() {
                libc::dlclose(handle);
                return Err("randomx_alloc_cache returned null".to_string());
            }
            (fn_init_cache)(cache_ptr, initial_seed.as_ptr(), initial_seed.len());
            let vm_ptr = (fn_create_vm)(flags, cache_ptr, std::ptr::null_mut());
            if vm_ptr.is_null() {
                (fn_release_cache)(cache_ptr);
                libc::dlclose(handle);
                return Err("randomx_create_vm returned null".to_string());
            }
            Ok(Self {
                handle,
                cache_ptr,
                vm_ptr,
                flags,
                active_seed: initial_seed.to_vec(),
                fn_init_cache,
                fn_create_vm,
                fn_calculate_hash,
                fn_destroy_vm,
                fn_release_cache,
                lib_path,
            })
        }
    }

    pub fn ensure_seed(&mut self, seed_key: &[u8]) -> Result<(), &'static str> {
        if self.active_seed == seed_key {
            return Ok(());
        }
        unsafe {
            (self.fn_destroy_vm)(self.vm_ptr);
            (self.fn_init_cache)(self.cache_ptr, seed_key.as_ptr(), seed_key.len());
            let new_vm = (self.fn_create_vm)(self.flags, self.cache_ptr, std::ptr::null_mut());
            if new_vm.is_null() {
                return Err("failed to re-create RandomX VM after seed rotation");
            }
            self.vm_ptr = new_vm;
        }
        self.active_seed.clear();
        self.active_seed.extend_from_slice(seed_key);
        Ok(())
    }

    pub fn hash(&mut self, header_bytes: &[u8], seed_key: &[u8]) -> Result<[u8; 32], &'static str> {
        self.ensure_seed(seed_key)?;
        let mut out = [0u8; 32];
        unsafe {
            (self.fn_calculate_hash)(
                self.vm_ptr,
                header_bytes.as_ptr(),
                header_bytes.len(),
                out.as_mut_ptr(),
            );
        }
        Ok(out)
    }
}

impl Drop for RandomXLight {
    fn drop(&mut self) {
        unsafe {
            (self.fn_destroy_vm)(self.vm_ptr);
            (self.fn_release_cache)(self.cache_ptr);
            libc::dlclose(self.handle);
        }
    }
}
