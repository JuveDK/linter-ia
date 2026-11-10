#![allow(unused_mut, unused_variables)]
// Test fixture para validar auditoría de Rust + ASM embebido
pub fn test_performance_and_embedded() {
    let mut items = vec![1, 2, 3];

    for i in 0..100 {
        // Violación de silicio: clone() en bucle caliente
        let cloned = items.clone();
        
        // Violación de silicio: Heap allocation innecesaria en bucle
        let msg = String::from("numero: ") + &i.to_string();
    }

    // Violación de silicio: Bloque unsafe sin contrato // SAFETY:
    unsafe {
        // Bloque ASM embebido con defecto de silicio: 0x0001 (pila desalineada antes de call)
        core::arch::asm!(
            "sub rsp, 28h",
            "call 0x1000",
            "add rsp, 28h"
        );
    }
}
