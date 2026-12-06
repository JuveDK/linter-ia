@echo off
title ASMLINT-ADVERSARIAL // RED-TEAM HACKER ENGINE
cd /d "%~dp0"
echo ======================================================================
echo  LANZADOR INDEPENDIENTE ASMLINT ADVERSARIAL
echo ======================================================================
echo.
"asmlint.exe" --adversarial-runner --rounds 10
pause
