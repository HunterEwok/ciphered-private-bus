// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Several libraries of the header in one program: the one that this crate links, and others that are loaded while it
//! runs. A core belongs to the library that made it, and every function that is given the core calls that library;
//! the other functions call the one that `Library::during` names, and the linked one without it.

use core::ffi::{CStr, c_char, c_int, c_void};
use core::ptr::NonNull;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fmt;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use crate::bindings::{cpb_build_feature, cpb_core, cpb_core_config, cpb_status};
use crate::functions::Functions;

unsafe extern "C" {
    fn dlopen(file: *const c_char, mode: c_int) -> *mut c_void;
    fn dlsym(library: *mut c_void, name: *const c_char) -> *mut c_void;
    fn dlerror() -> *const c_char;
}

/// `RTLD_NOW`: a library with a function missing is refused when it is loaded, not at the first call. Its names
/// are not those of the program (`RTLD_LOCAL`, which is 0).
const RESOLVE_AT_ONCE: c_int = 2;

/// A library of the header, which stays in the program until its end.
#[derive(Clone, Copy)]
pub struct Library {
    functions: &'static Functions,
}

static LINKED: Functions = Functions::LINKED;
/// Whether there is another library than the linked one: without one no call has to look for its library.
static HAS_ANOTHER: AtomicBool = AtomicBool::new(false);
/// The library of each core that was made since there is another one, by the address of the core.
static OF_CORES: Mutex<BTreeMap<usize, Library>> = Mutex::new(BTreeMap::new());

thread_local! {
    static CHOSEN: Cell<Library> = const { Cell::new(Library::LINKED) };
}

impl Library {
    /// The library that this crate links.
    pub const LINKED: Self = Self { functions: &LINKED };

    /// Loads the shared library `file`.
    ///
    /// # Safety
    ///
    /// The file is a library of the header of this version of the interface: its functions are declared as there.
    ///
    /// # Errors
    ///
    /// The file is no library that can be loaded, or a function of the header is missing in it.
    pub unsafe fn load(file: &Path) -> Result<Self, String> {
        let name = CString::new(file.as_os_str().as_bytes()).map_err(|error| error.to_string())?;
        // SAFETY: the name ends with a zero byte and lives through the call.
        let Some(library) = NonNull::new(unsafe { dlopen(name.as_ptr(), RESOLVE_AT_ONCE) }) else {
            // SAFETY: `dlopen` just failed, so that this gives a text that ends with a zero byte or NULL.
            let reason = unsafe { dlerror() };
            if reason.is_null() {
                return Err(format!("{} was not loaded", file.display()));
            }
            // SAFETY: as above; the text is copied before another call can change it.
            return Err(unsafe { CStr::from_ptr(reason) }.to_string_lossy().into_owned());
        };
        // SAFETY: the library stays loaded, and the names end with a zero byte.
        let find = |function: &'static CStr| NonNull::new(unsafe { dlsym(library.as_ptr(), function.as_ptr()) });
        // SAFETY: as the caller promises, the functions of the library are those of the header.
        let functions = unsafe { Functions::found(find) }
            .map_err(|missing| format!("{} has no function {}", file.display(), missing.to_string_lossy()))?;
        HAS_ANOTHER.store(true, Ordering::Release);
        Ok(Self { functions: Box::leak(Box::new(functions)) })
    }

    /// Whether the build has every function of the part `part` of the interface (`cpb_build_features`).
    #[must_use]
    pub fn has(self, part: cpb_build_feature) -> bool {
        // SAFETY: the function takes nothing and keeps nothing.
        let parts = unsafe { (self.functions.cpb_build_features)() };
        parts & part.0 == part.0
    }

    /// Does `act`, during which the functions that are given no core are those of this library, and a core that is made
    /// belongs to it.
    pub fn during<T>(self, act: impl FnOnce() -> T) -> T {
        /// Chooses the library of before again, also if the act panics.
        struct Before(Library);
        impl Drop for Before {
            fn drop(&mut self) {
                CHOSEN.set(self.0);
            }
        }
        let _before = Before(CHOSEN.replace(self));
        act()
    }
}

impl PartialEq for Library {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self.functions, other.functions)
    }
}

impl Eq for Library {}

impl fmt::Debug for Library {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(if *self == Self::LINKED { "Library(linked)" } else { "Library(loaded)" })
    }
}

/// The functions of the library that `Library::during` names.
pub(crate) fn chosen() -> &'static Functions {
    CHOSEN.get().functions
}

/// The functions of the library that made `core`; those of the linked one for what is no core, such as NULL.
pub(crate) fn of_object(core: *const cpb_core) -> &'static Functions {
    if !HAS_ANOTHER.load(Ordering::Acquire) {
        return &LINKED;
    }
    let of_cores = OF_CORES.lock().unwrap_or_else(PoisonError::into_inner);
    of_cores.get(&core.addr()).copied().unwrap_or(Library::LINKED).functions
}

/// `cpb_core_init` of the library that `Library::during` names, to which the core belongs from then on.
///
/// # Safety
///
/// As the header says.
pub unsafe extern "C" fn cpb_core_init(
    core: *mut *mut cpb_core,
    memory: *mut c_void,
    memory_size: usize,
    config: *const cpb_core_config,
) -> cpb_status {
    let library = CHOSEN.get();
    // SAFETY: the caller keeps to the header.
    let status = unsafe { (library.functions.cpb_core_init)(core, memory, memory_size, config) };
    if core.is_null() {
        // No core was made: the library refuses the call.
        return status;
    }
    if status == cpb_status::CPB_STATUS_OK && HAS_ANOTHER.load(Ordering::Acquire) {
        // SAFETY: the caller gives a valid pointer or NULL, and it is not NULL.
        let made = unsafe { *core };
        OF_CORES.lock().unwrap_or_else(PoisonError::into_inner).insert(made.addr(), library);
    }
    status
}

#[cfg(test)]
mod tests {
    use core::ptr;
    use std::path::Path;

    use super::{Library, chosen, cpb_core_init, of_object};
    use crate::bindings::{
        CPB_MEMORY_ALIGNMENT, cpb_cipher_suite, cpb_core_config, cpb_core_limits, cpb_key_location, cpb_status,
    };
    use crate::functions::cpb_core_memory_size;

    const LINKED_FILE: &str = concat!(env!("CPB_LIBRARY_DIR"), "/libcpb.so");
    /// Those of a small device that can host.
    const LIMITS: cpb_core_limits = cpb_core_limits {
        max_peers: 2,
        max_open_transfers: 2,
        max_queued_packets: 2,
        receive_window: 64,
        max_hosted_members: 2,
        kept_owner_key_updates: 2,
        max_hosted_epochs: 2,
        max_admission_requests: 2,
        max_bootstrapping_codes: 2,
        max_copied_keys: 2,
        max_message_part: 512,
        max_queued_outputs: 16,
        max_log_records: 16,
        max_addresses_per_peer: 2,
    };
    const NO_FILE: &str = "/no/such/library.so";

    #[test]
    fn a_core_belongs_to_the_library_that_made_it() -> Result<(), String> {
        // Another file of the same library is another library to the linker.
        let file = std::env::temp_dir().join(format!("another-library-{}.so", std::process::id()));
        std::fs::copy(LINKED_FILE, &file).map_err(|error| error.to_string())?;
        // SAFETY: it is a copy of the library of the header that this crate links.
        let another = unsafe { Library::load(&file) };
        std::fs::remove_file(&file).map_err(|error| error.to_string())?;
        let another = another?;
        assert_ne!(another, Library::LINKED);
        let suites = [cpb_cipher_suite::CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256];
        let config = cpb_core_config {
            struct_size: u32::try_from(size_of::<cpb_core_config>()).unwrap_or(u32::MAX),
            cipher_suites: suites.as_ptr(),
            cipher_suite_count: 1,
            limits: LIMITS,
            device_key_location: cpb_key_location::CPB_KEY_IN_LIBRARY,
            default_receive_limit: 1,
        };
        let mut size = 0;
        // SAFETY: both pointers are valid for the call.
        let asked = unsafe { cpb_core_memory_size(&raw const config, &raw mut size) };
        if asked != cpb_status::CPB_STATUS_OK {
            return Err(format!("cpb_core_memory_size returned {asked:?}"));
        }
        let alignment = usize::try_from(CPB_MEMORY_ALIGNMENT).map_err(|error| error.to_string())?;
        let mut memory = vec![0_u8; size.saturating_add(alignment)];
        let start = memory.as_mut_ptr();
        // SAFETY: the memory has room for the offset and the size after it.
        let start = unsafe { start.add(start.align_offset(alignment)) };
        for library in [another, Library::LINKED, another] {
            let mut core = ptr::null_mut();
            let made = library.during(|| {
                assert!(ptr::eq(chosen(), library.functions));
                // SAFETY: the memory is as large and aligned as the library asks and outlives the core.
                unsafe { cpb_core_init(&raw mut core, start.cast(), size, &raw const config) }
            });
            assert_eq!(made, cpb_status::CPB_STATUS_OK);
            assert!(ptr::eq(of_object(core), library.functions));
            assert!(ptr::eq(chosen(), Library::LINKED.functions));
        }
        Ok(())
    }

    #[test]
    fn a_file_that_is_no_library_is_named() {
        // SAFETY: there is no such file.
        let loaded = unsafe { Library::load(Path::new(NO_FILE)) };
        assert!(loaded.is_err_and(|reason| reason.contains(NO_FILE)));
    }
}
