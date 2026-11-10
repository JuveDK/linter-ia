#[inline(always)]
pub fn find_newline(slice: &[u8]) -> Option<usize> {
    #[cfg(target_arch = "x86_64")]
    {
        if is_x86_feature_detected!("avx2") && slice.len() >= 32 {
            // SAFETY: Invariantes validados por is_x86_feature_detected! y slice.len() >= 32
            unsafe {
                return find_newline_avx2(slice);
            }
        }
    }
    slice.iter().position(|&b| b == b'\n' || b == b'\r')
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
// SAFETY: Requiere target_feature avx2 habilitado y slice.len() >= 32
unsafe fn find_newline_avx2(slice: &[u8]) -> Option<usize> {
    use std::arch::x86_64::*;

    let target_lf = _mm256_set1_epi8(b'\n' as i8);
    let target_cr = _mm256_set1_epi8(b'\r' as i8);
    let mut offset = 0;

    while offset + 32 <= slice.len() {
        // SAFETY: Carga y comparación SIMD AVX2 dentro de los límites de slice (offset + 32 <= slice.len())
        unsafe {
            let chunk = _mm256_loadu_si256(slice.as_ptr().add(offset) as *const __m256i);
            let cmp_lf = _mm256_cmpeq_epi8(chunk, target_lf);
            let cmp_cr = _mm256_cmpeq_epi8(chunk, target_cr);
            let combined = _mm256_or_si256(cmp_lf, cmp_cr);
            let mask = _mm256_movemask_epi8(combined);

            if mask != 0 {
                let trailing = mask.trailing_zeros() as usize;
                return Some(offset + trailing);
            }
        }
        offset += 32;
    }

    slice[offset..].iter().position(|&b| b == b'\n' || b == b'\r').map(|p| offset + p)
}
