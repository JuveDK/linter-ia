package main

import (
	"fmt"
	"time"
)

func main() {
	// Preasignación de capacidad para evitar realocaciones continuas de Heap en bucle
	nums := make([]int, 0, 10)

	// 1. Goroutine con parámetro explícito: evita captura de variable en carrera de datos
	for i := 0; i < 10; i++ {
		go func(val int) {
			fmt.Println(val)
		}(i)

		// 2. Append seguro sobre capacidad predimensionada
		nums = append(nums, i)
	}

	// 3. Canal con búfer mínimo: previene bloqueo permanente y fuga de goroutines
	ch := make(chan int, 1)

	// 4. Captura explícita de valor de retorno sin descarte ciego
	now := time.Now()

	fmt.Println("Done", ch, nums, now)
}
