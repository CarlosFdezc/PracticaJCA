# Informe del Proyecto: Sistema Seguro de Gestión de Informes (JCA)

## 1. Introducción

El objetivo de este proyecto es desarrollar una aplicación en Java que garantice la seguridad en la transmisión y almacenamiento de informes confidenciales. El sistema implementa mecanismos robustos de criptografía utilizando la Java Cryptography Architecture (JCA) y la librería Bouncy Castle para asegurar la autenticidad, integridad y confidencialidad de la información.

## 2. Arquitectura del Sistema

El sistema simula un flujo de trabajo seguro entre dos roles principales:

- **Técnico**: Responsable de crear, firmar digitalmente y cifrar el informe confidencial.
- **Auditor**: Responsable de recibir el paquete seguro, descifrarlo y verificar la firma digital para validar la autoría e integridad del documento.

### Flujo de Datos

1.  **Autenticación**: Los usuarios se validan contra un sistema de credenciales almacenadas de forma segura (hashes).
2.  **Firma Digital**: El Técnico firma el documento original.
3.  **Cifrado**: El documento firmado se cifra para su transmisión.
4.  **Transmisión**: Simulación de envío a través de una red insegura.
5.  **Descifrado**: El Auditor recupera el contenido original.
6.  **Verificación**: El Auditor comprueba la validez de la firma digital.

## 3. Implementación de Seguridad

### 3.1. Gestión de Claves (KeyStore)

Se utiliza un almacén de claves (`keystore_global.jks`) gestionado por la clase `GestorKeyStore`. Este almacén contiene:

- **Par de Claves del Técnico**: Clave Privada (para firmar) y Certificado de Clave Pública (para verificar).
- **Seguridad**: El acceso al KeyStore y a la clave privada está protegido por contraseñas independientes.

### 3.2. Autenticación de Usuarios

- **Mecanismo**: Hashing de contraseñas.
- **Algoritmo**: `SHA-256`.
- **Implementación**: Las contraseñas no se guardan en texto plano. Se almacena su hash SHA-256 y, al iniciar sesión, se calcula el hash de la contraseña introducida para compararlo con el almacenado.

### 3.3. Confidencialidad (Cifrado Simétrico)

- **Algoritmo**: `PBEWithSHA256And256BitAES-CBC-BC` (Password Based Encryption).
- **Detalles**:
  - Uso de **AES-256** para un cifrado fuerte.
  - Generación de un **Salt** aleatorio de 8 bytes para evitar ataques de diccionario (Rainbow Tables).
  - **1000 iteraciones** en la derivación de la clave para dificultar ataques de fuerza bruta.
  - Uso de **Bouncy Castle Provider** para acceder a algoritmos avanzados no presentes en la instalación estándar de Java por defecto.

### 3.4. Integridad y No Repudio (Firma Digital)

- **Algoritmo**: `SHA256withRSA`.
- **Proceso**:
  1.  Se genera un resumen (hash) del documento original usando SHA-256.
  2.  Este resumen se cifra asimétricamente usando la **Clave Privada** del Técnico (RSA).
- **Verificación**: El Auditor usa la **Clave Pública** del Técnico (extraída del certificado en el KeyStore) para descifrar la firma y comparar el hash resultante con el del documento recibido.

## 4. Componentes del Código

- **`SistemaSeguro.java`**: Clase principal que orquesta todo el flujo de ejecución.
- **`Tecnico.java`**: Implementa la lógica de login, firma y generación del paquete seguro.
- **`Auditor.java`**: Implementa la lógica de login, descifrado y verificación de firma.
- **`UtilidadCifrado.java`**: Clase utilitaria que encapsula las operaciones criptográficas de bajo nivel (Cifrado/Descifrado PBE).
- **`GestorKeyStore.java`**: Abstracción para facilitar la carga y lectura del fichero `.jks`.

## 5. Guía de Ejecución

Para ejecutar el sistema, se dispone de scripts automatizados:

1.  **Generación de Claves**: Ejecutar `create_keystore.bat` (o manualmente mediante `keytool`) para generar el fichero `keystore_global.jks` necesario.
2.  **Ejecución del Sistema**: Ejecutar `run_SistemaSeguro.bat`.

El sistema mostrará por consola la traza completa de:

- Carga del KeyStore.
- Autenticación del Técnico.
- Generación de archivos seguros (`.enc`, `.sig`).
- Autenticación del Auditor.
- Descifrado y visualización del contenido.
- Resultado de la verificación de la firma (INTEGRO/MANIPULADO).

## 6. Conclusiones

El sistema cumple con los requisitos de seguridad modernos. El uso de **AES-256** garantiza que el contenido es inaccesible para terceros sin la contraseña compartida. La firma digital con **RSA** asegura que cualquier modificación en el archivo (incluso de un solo bit) sea detectada por el auditor, y garantiza que el documento proviene inequívocamente del técnico autorizado.
