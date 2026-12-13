//! Native accelerator queries, run only inside the crash-isolated probe child:
//! NVIDIA NVML on Windows (`nvml.dll` from System32 only) and Linux
//! (`libnvidia-ml.so.1`), Metal on Apple Silicon macOS, nothing elsewhere.
//! Every driver entry point is resolved at run time, so a host without the
//! driver reports `NoSupportedAccelerator` instead of failing to start.
#[cfg(any(
    windows,
    target_os = "linux",
    all(target_os = "macos", target_arch = "aarch64")
))]
use super::NativeDeviceSnapshot;
use super::NativeProbeSnapshot;
#[cfg(any(
    windows,
    target_os = "linux",
    all(target_os = "macos", target_arch = "aarch64")
))]
use std::ffi::{CStr, c_void};

pub(super) fn detect() -> NativeProbeSnapshot {
    #[cfg(any(windows, target_os = "linux"))]
    let snapshot = nvml::detect();
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let snapshot = metal::detect();
    #[cfg(not(any(
        windows,
        target_os = "linux",
        all(target_os = "macos", target_arch = "aarch64")
    )))]
    let snapshot = NativeProbeSnapshot::NoSupportedAccelerator;
    snapshot
}

/// A dynamically loaded driver library, unloaded on drop.
#[cfg(windows)]
struct Library(windows_sys::Win32::Foundation::HMODULE);

#[cfg(windows)]
impl Library {
    /// Loads `name` from System32 only, never the application or current
    /// directory or `PATH`.
    fn open_system(name: &str) -> Option<Self> {
        use windows_sys::Win32::System::LibraryLoader::{
            LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
        };
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        // SAFETY: `wide` is a NUL-terminated UTF-16 file name and the null
        // file handle is reserved; the result is a module handle or null.
        let module = unsafe {
            LoadLibraryExW(
                wide.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        (!module.is_null()).then(|| Self(module))
    }

    fn symbol(&self, name: &CStr) -> Option<*const c_void> {
        use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
        // SAFETY: `self.0` is a live module handle and `name` is NUL-terminated.
        let address = unsafe { GetProcAddress(self.0, name.as_ptr().cast()) };
        address.map(|function| function as *const c_void)
    }
}

#[cfg(windows)]
impl Drop for Library {
    fn drop(&mut self) {
        // Catch a violated ownership invariant before calling the native API.
        #[cfg(test)]
        assert!(
            !self.0.is_null(),
            "driver library wrapper owns a null handle"
        );
        // SAFETY: `self.0` came from a successful LoadLibraryExW and no
        // resolved symbol is used after the library is dropped.
        unsafe {
            windows_sys::Win32::Foundation::FreeLibrary(self.0);
        }
    }
}

/// A dynamically loaded driver library, unloaded on drop.
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
struct Library(*mut c_void);

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
impl Library {
    fn open(path: &CStr) -> Option<Self> {
        // SAFETY: `path` is NUL-terminated; dlopen returns a handle or null.
        let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        (!handle.is_null()).then(|| Self(handle))
    }

    fn symbol(&self, name: &CStr) -> Option<*const c_void> {
        // SAFETY: `self.0` is a live dlopen handle and `name` is NUL-terminated.
        let address = unsafe { libc::dlsym(self.0, name.as_ptr()) };
        (!address.is_null()).then_some(address.cast_const())
    }
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
impl Drop for Library {
    fn drop(&mut self) {
        // Catch a violated ownership invariant before calling the native API.
        #[cfg(test)]
        assert!(
            !self.0.is_null(),
            "driver library wrapper owns a null handle"
        );
        // SAFETY: `self.0` came from a successful dlopen and no resolved
        // symbol is used after the library is dropped.
        unsafe {
            libc::dlclose(self.0);
        }
    }
}

/// Converts a NUL-terminated C buffer to text, never reading past its end.
#[cfg(any(windows, target_os = "linux"))]
fn buffer_text(buffer: &[std::ffi::c_char]) -> String {
    let bytes: Vec<u8> = buffer
        .iter()
        .take_while(|&&byte| byte != 0)
        .map(|&byte| byte as u8)
        .collect();
    String::from_utf8_lossy(&bytes).trim().to_owned()
}

#[cfg(any(windows, target_os = "linux"))]
mod nvml {
    use super::{Library, NativeDeviceSnapshot, NativeProbeSnapshot, buffer_text};
    use std::ffi::{CStr, c_char, c_int, c_uint, c_void};

    type Device = *mut c_void;

    /// `nvmlMemory_t`.
    #[repr(C)]
    #[derive(Default)]
    struct Memory {
        total: u64,
        free: u64,
        used: u64,
    }

    type NoArguments = unsafe extern "C" fn() -> c_int;
    type GetCount = unsafe extern "C" fn(*mut c_uint) -> c_int;
    type GetHandle = unsafe extern "C" fn(c_uint, *mut Device) -> c_int;
    type GetName = unsafe extern "C" fn(Device, *mut c_char, c_uint) -> c_int;
    type GetDriverVersion = unsafe extern "C" fn(*mut c_char, c_uint) -> c_int;
    type GetMemory = unsafe extern "C" fn(Device, *mut Memory) -> c_int;
    type GetUuid = unsafe extern "C" fn(Device, *mut c_char, c_uint) -> c_int;

    const SUCCESS: c_int = 0;
    /// `NVML_DEVICE_NAME_V2_BUFFER_SIZE`.
    const NAME_BUFFER: usize = 96;
    /// `NVML_SYSTEM_DRIVER_VERSION_BUFFER_SIZE`.
    const DRIVER_BUFFER: usize = 80;
    /// `NVML_DEVICE_UUID_V2_BUFFER_SIZE`.
    const UUID_BUFFER: usize = 96;
    const MAX_DEVICES: c_uint = 64;

    /// Resolved NVML entry points. Constructed only by [`Api::load`], which
    /// keeps the borrowed library loaded for the struct's lifetime.
    struct Api<'library> {
        init: NoArguments,
        shutdown: NoArguments,
        count: GetCount,
        handle: GetHandle,
        name: GetName,
        driver_version: GetDriverVersion,
        memory: GetMemory,
        /// Optional: a driver without it reports no physical identity.
        uuid: Option<GetUuid>,
        _library: &'library Library,
    }

    impl<'library> Api<'library> {
        fn load(library: &'library Library) -> Option<Self> {
            let symbol = |name: &CStr| library.symbol(name);
            let (init, shutdown, count, handle, name, driver_version, memory) = (
                symbol(c"nvmlInit_v2")?,
                symbol(c"nvmlShutdown")?,
                symbol(c"nvmlDeviceGetCount_v2")?,
                symbol(c"nvmlDeviceGetHandleByIndex_v2")?,
                symbol(c"nvmlDeviceGetName")?,
                symbol(c"nvmlSystemGetDriverVersion")?,
                symbol(c"nvmlDeviceGetMemoryInfo")?,
            );
            let uuid = symbol(c"nvmlDeviceGetUUID");
            // SAFETY: each address is the non-null export of that name, and
            // each type matches the documented NVML C prototype of that
            // function; C and the platform's C convention coincide here.
            unsafe {
                Some(Self {
                    init: std::mem::transmute::<*const c_void, NoArguments>(init),
                    shutdown: std::mem::transmute::<*const c_void, NoArguments>(shutdown),
                    count: std::mem::transmute::<*const c_void, GetCount>(count),
                    handle: std::mem::transmute::<*const c_void, GetHandle>(handle),
                    name: std::mem::transmute::<*const c_void, GetName>(name),
                    driver_version: std::mem::transmute::<*const c_void, GetDriverVersion>(
                        driver_version,
                    ),
                    memory: std::mem::transmute::<*const c_void, GetMemory>(memory),
                    uuid: uuid.map(|uuid| std::mem::transmute::<*const c_void, GetUuid>(uuid)),
                    _library: library,
                })
            }
        }
    }

    pub(super) fn detect() -> NativeProbeSnapshot {
        #[cfg(windows)]
        let library = Library::open_system("nvml.dll");
        #[cfg(target_os = "linux")]
        let library = Library::open(c"libnvidia-ml.so.1");
        let Some(library) = library else {
            return NativeProbeSnapshot::NoSupportedAccelerator;
        };
        let Some(api) = Api::load(&library) else {
            return NativeProbeSnapshot::Failed("nvml_symbol_missing");
        };
        // SAFETY: `init` is the resolved nvmlInit_v2, taking no arguments.
        if unsafe { (api.init)() } != SUCCESS {
            return NativeProbeSnapshot::Failed("nvml_init_failed");
        }
        let snapshot = query(&api);
        // SAFETY: `shutdown` is the resolved nvmlShutdown, balancing the
        // successful init above; no NVML handle is used afterwards.
        unsafe {
            (api.shutdown)();
        }
        snapshot
    }

    /// Requires a successful `nvmlInit_v2` on `api`.
    fn query(api: &Api<'_>) -> NativeProbeSnapshot {
        let failed = NativeProbeSnapshot::Failed("nvml_query_failed");
        let mut count: c_uint = 0;
        // SAFETY: `count` is a valid out-pointer for nvmlDeviceGetCount_v2.
        if unsafe { (api.count)(&mut count) } != SUCCESS {
            return failed;
        }
        if count == 0 {
            return NativeProbeSnapshot::NoSupportedAccelerator;
        }
        let mut driver = [0 as c_char; DRIVER_BUFFER];
        // SAFETY: `driver` is a writable buffer of exactly the passed length.
        if unsafe { (api.driver_version)(driver.as_mut_ptr(), DRIVER_BUFFER as c_uint) } != SUCCESS
        {
            return failed;
        }
        let driver = buffer_text(&driver);
        let mut devices = Vec::new();
        for index in 0..count.min(MAX_DEVICES) {
            let mut device: Device = std::ptr::null_mut();
            let mut name = [0 as c_char; NAME_BUFFER];
            let mut memory = Memory::default();
            // SAFETY: `device` is a valid out-pointer and `index` is below the
            // reported device count.
            if unsafe { (api.handle)(index, &mut device) } != SUCCESS
                // SAFETY: `device` is the handle just returned; `name` is a
                // writable buffer of exactly the passed length.
                || unsafe { (api.name)(device, name.as_mut_ptr(), NAME_BUFFER as c_uint) }
                    != SUCCESS
                // SAFETY: `device` is the handle just returned and `memory` a
                // valid `nvmlMemory_t` out-pointer.
                || unsafe { (api.memory)(device, &mut memory) } != SUCCESS
            {
                return failed;
            }
            devices.push(NativeDeviceSnapshot {
                physical_id: uuid(api, device),
                device_id: format!("cuda:{index}"),
                accelerator_kind: "cuda",
                name: buffer_text(&name),
                driver_or_os_version: driver.clone(),
                memory_model: "discrete_vram",
                total_bytes: Some(memory.total),
                driver_free_bytes: Some(memory.free),
                total_unified_bytes: None,
                recommended_working_set_bytes: None,
                current_allocated_bytes: None,
            });
        }
        NativeProbeSnapshot::Ok(devices)
    }

    /// The device's raw NVML UUID text, read from the same `device` handle as
    /// its memory counters, or `None` when the driver cannot report one. The
    /// engine normalizes and validates it.
    fn uuid(api: &Api<'_>, device: Device) -> Option<String> {
        let read = api.uuid?;
        let mut text = [0 as c_char; UUID_BUFFER];
        // SAFETY: `device` is a live handle from nvmlDeviceGetHandleByIndex_v2
        // under the caller's successful init, and `text` is a writable buffer
        // of exactly the passed length.
        if unsafe { read(device, text.as_mut_ptr(), UUID_BUFFER as c_uint) } != SUCCESS {
            return None;
        }
        Some(buffer_text(&text)).filter(|text| !text.is_empty())
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod metal {
    use super::{Library, NativeDeviceSnapshot, NativeProbeSnapshot};
    use std::ffi::{CStr, c_char, c_void};

    type Id = *mut c_void;
    type Selector = *const c_void;
    type CreateDevice = unsafe extern "C" fn() -> Id;
    type RegisterSelector = unsafe extern "C" fn(*const c_char) -> Selector;
    type PoolPush = unsafe extern "C" fn() -> *mut c_void;
    type PoolPop = unsafe extern "C" fn(*mut c_void);
    type SendId = unsafe extern "C" fn(Id, Selector) -> Id;
    type SendText = unsafe extern "C" fn(Id, Selector) -> *const c_char;
    type SendU64 = unsafe extern "C" fn(Id, Selector) -> u64;
    type SendVoid = unsafe extern "C" fn(Id, Selector);

    fn sysctl_u64(name: &CStr) -> Option<u64> {
        let mut value = 0u64;
        let mut length = std::mem::size_of::<u64>();
        // SAFETY: `value` is a writable u64 whose size is passed in `length`,
        // and no new value is set.
        let result = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                (&mut value as *mut u64).cast(),
                &mut length,
                std::ptr::null_mut(),
                0,
            )
        };
        (result == 0 && length == std::mem::size_of::<u64>()).then_some(value)
    }

    fn sysctl_text(name: &CStr) -> Option<String> {
        let mut buffer = [0u8; 64];
        let mut length = buffer.len();
        // SAFETY: `buffer` is writable for the `length` bytes passed, and no
        // new value is set.
        let result = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                buffer.as_mut_ptr().cast(),
                &mut length,
                std::ptr::null_mut(),
                0,
            )
        };
        if result != 0 {
            return None;
        }
        let text = CStr::from_bytes_until_nul(&buffer[..length.min(buffer.len())]).ok()?;
        Some(text.to_string_lossy().trim().to_owned())
    }

    pub(super) fn detect() -> NativeProbeSnapshot {
        let Some(metal) = Library::open(c"/System/Library/Frameworks/Metal.framework/Metal") else {
            return NativeProbeSnapshot::NoSupportedAccelerator;
        };
        let Some(runtime) = Library::open(c"/usr/lib/libobjc.A.dylib") else {
            return NativeProbeSnapshot::Failed("objc_runtime_missing");
        };
        let (Some(create), Some(register), Some(send), Some(push), Some(pop)) = (
            metal.symbol(c"MTLCreateSystemDefaultDevice"),
            runtime.symbol(c"sel_registerName"),
            runtime.symbol(c"objc_msgSend"),
            runtime.symbol(c"objc_autoreleasePoolPush"),
            runtime.symbol(c"objc_autoreleasePoolPop"),
        ) else {
            return NativeProbeSnapshot::Failed("metal_symbol_missing");
        };
        // SAFETY: each address is the non-null export of that name and each
        // type matches its C prototype. On arm64, objc_msgSend must be called
        // through a pointer of the exact method signature, one per use below.
        let (create, register, push, pop, send_id, send_text, send_u64, send_void) = unsafe {
            (
                std::mem::transmute::<*const c_void, CreateDevice>(create),
                std::mem::transmute::<*const c_void, RegisterSelector>(register),
                std::mem::transmute::<*const c_void, PoolPush>(push),
                std::mem::transmute::<*const c_void, PoolPop>(pop),
                std::mem::transmute::<*const c_void, SendId>(send),
                std::mem::transmute::<*const c_void, SendText>(send),
                std::mem::transmute::<*const c_void, SendU64>(send),
                std::mem::transmute::<*const c_void, SendVoid>(send),
            )
        };
        // SAFETY: `register` is sel_registerName and each name is NUL-terminated.
        let selector = |name: &CStr| unsafe { register(name.as_ptr()) };
        // SAFETY: balanced by the pop below; autoreleased results die there.
        let pool = unsafe { push() };
        // SAFETY: MTLCreateSystemDefaultDevice takes no arguments and returns
        // a retained device or nil.
        let device = unsafe { create() };
        if device.is_null() {
            // SAFETY: `pool` came from the matching push above.
            unsafe { pop(pool) };
            return NativeProbeSnapshot::NoSupportedAccelerator;
        }
        // SAFETY: `device` is a live MTLDevice; `name` returns an NSString or nil.
        let name_object = unsafe { send_id(device, selector(c"name")) };
        let name = if name_object.is_null() {
            String::new()
        } else {
            // SAFETY: `name_object` is a live NSString; UTF8String returns a
            // NUL-terminated buffer valid until the pool is popped.
            let text = unsafe { send_text(name_object, selector(c"UTF8String")) };
            if text.is_null() {
                String::new()
            } else {
                // SAFETY: non-null, NUL-terminated, and alive until the pop.
                unsafe { CStr::from_ptr(text) }
                    .to_string_lossy()
                    .trim()
                    .to_owned()
            }
        };
        // SAFETY: both are MTLDevice properties returning uint64_t/NSUInteger.
        let recommended = unsafe { send_u64(device, selector(c"recommendedMaxWorkingSetSize")) };
        // SAFETY: as above.
        let allocated = unsafe { send_u64(device, selector(c"currentAllocatedSize")) };
        // SAFETY: balances the +1 reference from MTLCreateSystemDefaultDevice,
        // then drains the pool; no Objective-C object is used afterwards.
        unsafe {
            send_void(device, selector(c"release"));
            pop(pool);
        }
        NativeProbeSnapshot::Ok(vec![NativeDeviceSnapshot {
            physical_id: None,
            device_id: "mps:0".into(),
            accelerator_kind: "mps",
            name,
            driver_or_os_version: sysctl_text(c"kern.osproductversion").unwrap_or_default(),
            memory_model: "unified_memory",
            total_bytes: None,
            driver_free_bytes: None,
            total_unified_bytes: sysctl_u64(c"hw.memsize"),
            recommended_working_set_bytes: Some(recommended),
            current_allocated_bytes: Some(allocated),
        }])
    }
}

#[cfg(all(
    test,
    any(
        windows,
        target_os = "linux",
        all(target_os = "macos", target_arch = "aarch64")
    )
))]
#[path = "native_loader_regressions.rs"]
mod tests;
