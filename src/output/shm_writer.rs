use crate::LintIssue;
use crate::shm::MemoriaxShm;
use crate::shm::protocol::{DiagnosticsPacket, DIAGNOSTICS_MAGIC, MAX_ISSUES_IN_SHM_SECTOR};

pub fn write_diagnostics_to_shm(shm: &MemoriaxShm, issues: &[LintIssue]) -> Result<usize, String> {
    let count = issues.len().min(MAX_ISSUES_IN_SHM_SECTOR);

    // Escribir físicamente en el sector reservado para diagnósticos de MEMORIAx SHM
    // (Inmediatamente tras el header base de 64 bytes)
    // Se escribe in-place con operaciones volátiles para evitar alocación de 4.1 KB en la pila
    // SAFETY: shm.as_mut_ptr() apunta a una región SHM mapeada válida de tamaño >= 4096 bytes garantizada por MemoriaxShm
    unsafe {
        let dest = shm.as_mut_ptr().add(64) as *mut DiagnosticsPacket;

        // Escribir cabecera del paquete
        std::ptr::write_volatile(&mut (*dest).magic, DIAGNOSTICS_MAGIC);
        std::ptr::write_volatile(&mut (*dest).count, count as u32);
        std::ptr::write_volatile(&mut (*dest).total_detected, issues.len() as u32);
        std::ptr::write_volatile(&mut (*dest).reserved, 0);

        // Copiar los issues directamente al array de memoria compartida
        let issues_dest = (*dest).issues.as_mut_ptr();
        std::ptr::copy_nonoverlapping(issues.as_ptr(), issues_dest, count);

        // sfence de hardware para garantizar que las stores lleguen a memoria antes de notificar
        #[cfg(target_arch = "x86_64")]
        std::arch::x86_64::_mm_sfence();

        // Notificar a MEMORIAx en la cabecera base (offset 0):
        // status = 1 (Ready), cmd = 0x544E494C ('LINT'), length = count
        let header_ptr = shm.as_mut_ptr() as *mut u32;
        std::ptr::write_volatile(header_ptr.add(1), 1); // status
        std::ptr::write_volatile(header_ptr.add(2), DIAGNOSTICS_MAGIC); // cmd ('LINT')
        std::ptr::write_volatile(header_ptr.add(3), count as u32); // length

        #[cfg(target_arch = "x86_64")]
        std::arch::x86_64::_mm_sfence();
    }

    Ok(count)
}
