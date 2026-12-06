pub mod protocol;

use std::ffi::c_void;
#[cfg(windows)]
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
#[cfg(windows)]
use windows_sys::Win32::System::Memory::{
    OpenFileMappingA, MapViewOfFile, UnmapViewOfFile,
    FILE_MAP_READ, FILE_MAP_WRITE,
};

pub const SHM_NAME: &[u8] = b"Local\\MEMORIAx_SHM\0";
pub const SHM_MAGIC: u32 = 0x584D4853; // 'SHMX'
pub const SHM_TOTAL_SIZE: usize = 65536;

pub const CMD_STORE: u32 = 1;
pub const CMD_RECALL: u32 = 2;
pub const CMD_STATUS: u32 = 3;

#[repr(C)]
pub struct ShmHeader {
    pub magic: u32,
    pub status: u32,
    pub cmd: u32,
    pub length: u32,
    pub arg1: u64,
    pub arg2: u64,
}

#[cfg(windows)]
pub struct MemoriaxShm {
    handle: HANDLE,
    ptr: *mut c_void,
}

#[cfg(not(windows))]
pub struct MemoriaxShm {
    ptr: *mut c_void,
}

unsafe impl Send for MemoriaxShm {}
unsafe impl Sync for MemoriaxShm {}

#[cfg(windows)]
impl MemoriaxShm {
    pub fn open() -> Result<Self, String> {
        // SAFETY: Apertura y mapeo de memoria compartida Win32 OpenFileMappingA / MapViewOfFile
        unsafe {
            let handle = OpenFileMappingA(
                FILE_MAP_READ | FILE_MAP_WRITE,
                0,
                SHM_NAME.as_ptr(),
            );

            if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                return Err("No se pudo abrir Local\\MEMORIAx_SHM (MEMORIAx no está corriendo o permisos denegados)".to_string());
            }

            let ptr = MapViewOfFile(
                handle,
                FILE_MAP_READ | FILE_MAP_WRITE,
                0,
                0,
                SHM_TOTAL_SIZE,
            );

            if ptr.Value.is_null() {
                CloseHandle(handle);
                return Err("Fallo al mapear la vista de memoria de Local\\MEMORIAx_SHM".to_string());
            }

            let raw_ptr = ptr.Value;
            let header = &*(raw_ptr as *const ShmHeader);
            if header.magic != SHM_MAGIC {
                UnmapViewOfFile(ptr);
                CloseHandle(handle);
                return Err(format!("Magic inválido en SHM: 0x{:08X} (esperado 0x{:08X})", header.magic, SHM_MAGIC));
            }

            Ok(Self {
                handle,
                ptr: raw_ptr,
            })
        }
    }

    pub fn header(&self) -> &ShmHeader {
        // SAFETY: Lectura del encabezado ShmHeader desde puntero mapeado válido y verificado
        unsafe { &*(self.ptr as *const ShmHeader) }
    }

    pub fn as_mut_ptr(&self) -> *mut c_void {
        self.ptr
    }

    pub fn is_online(&self) -> bool {
        self.header().magic == SHM_MAGIC
    }
}

#[cfg(not(windows))]
impl MemoriaxShm {
    pub fn open() -> Result<Self, String> {
        Err("MEMORIAx SHM solo está disponible en Windows".to_string())
    }

    pub fn header(&self) -> &ShmHeader {
        // SAFETY: En plataformas no-Windows MemoriaxShm nunca se instancia vía open()
        unsafe { &*(self.ptr as *const ShmHeader) }
    }

    pub fn as_mut_ptr(&self) -> *mut c_void {
        self.ptr
    }

    pub fn is_online(&self) -> bool {
        false
    }
}

#[cfg(windows)]
impl Drop for MemoriaxShm {
    fn drop(&mut self) {
        // SAFETY: Desmapeo y cierre de handles Win32 en Drop
        unsafe {
            if !self.ptr.is_null() {
                let view = windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS { Value: self.ptr };
                UnmapViewOfFile(view);
            }
            if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
                CloseHandle(self.handle);
            }
        }
    }
}
