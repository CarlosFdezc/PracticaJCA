@echo off
echo [INFO] Iniciando Sistema Seguro...
cd jca
call mvn clean compile exec:java -Dexec.mainClass="es.upsa.SistemaSeguro"
pause
