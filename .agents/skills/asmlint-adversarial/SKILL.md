---
name: asmlint-adversarial
description: Lanza el Agente Adversarial Red Team (API OpenAI-compatible) contra el motor asmlint con diálogo gráfico nativo en Windows para autorizar el uso de API key y registro forense en .asmlint_breaches.md.
---

# Skill: asmlint-adversarial (Red Team Hacker Testing)

Este skill se activa cuando el usuario escribe `/asmlint-adversarial`, `/adversarial` o solicita explícitamente auditar `asmlint` con pruebas adversariales de silicio.

## Protocolo de Autorización y Diálogo Nativo:

Al iniciar el proceso adversarial, `asmlint` despliega inmediatamente un cuadro de diálogo gráfico nativo de Windows (`MessageBoxW` con `MB_SERVICE_NOTIFICATION`) directamente en la pantalla del usuario activo.

- Muestra el **Endpoint**, el **Modelo** y la **Cantidad de Rondas**.
- Botón **"Sí"**: Concede la autorización e inicia la suite de ataques y defensas.
- Botón **"No"**: Cancela inmediatamente la ejecución, garantizando **cero consumo de saldo ni llamadas HTTP a la API**.

## Ejecución:

Desde terminal o comando:
```powershell
asmlint.exe --adversarial --rounds 10
```
O mediante el lanzador [`ejecutar_adversarial.bat`](file:///d:/PROYECTOS%20IA/ATIGRAVITY-TOOLS/Linter-IA/ejecutar_adversarial.bat).

## Monitoreo:
- Telemetría de ataques en tiempo real (`Rondas`, `Brechas`, `Bloqueados`).
- Si se detecta una brecha de silicio o falso negativo, se detiene y se registra el payload en `.asmlint_breaches.md`.
