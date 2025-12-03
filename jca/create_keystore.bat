@echo off
echo [INFO] Generando Keystore Global...
set "PATH=C:\Program Files\Java\jdk-21\bin;%PATH%"

REM Limpiar si existe
if exist keystore_global.jks del keystore_global.jks

REM 1. Generar par de claves para el TECNICO
REM Alias: tecnico
REM Password clave: passTecnico
REM Password keystore: passGlobal
keytool -genkeypair -alias tecnico -keyalg RSA -keysize 2048 -sigalg SHA256withRSA -dname "CN=Tecnico, OU=IT, O=Empresa, L=Madrid, C=ES" -keypass passTecnico -keystore keystore_global.jks -storepass passGlobal -validity 365 -storetype JKS

REM 2. Generar par de claves para el AUDITOR
REM Alias: auditor
REM Password clave: auditor
REM Password keystore: passGlobal
keytool -genkeypair -alias auditor -keyalg RSA -keysize 2048 -sigalg SHA256withRSA -dname "CN=Auditor, OU=Audit, O=Empresa, L=Madrid, C=ES" -keypass auditor -keystore keystore_global.jks -storepass passGlobal -validity 365 -storetype JKS

echo [INFO] Keystore generado correctamente: keystore_global.jks
keytool -list -keystore keystore_global.jks -storepass passGlobal
