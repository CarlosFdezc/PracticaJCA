package es.upsa;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Scanner;
import es.upsa.Tecnico;
import es.upsa.Auditor;

public class SistemaSeguro {

    // Configuración de archivos
    private static final String FICHERO_KEYSTORE = "keystore_global.jks";
    private static final String INFORME_ORIGINAL = "informe_confidencial.txt";
    private static final String INFORME_CIFRADO = "informe_confidencial.txt.enc";
    private static final String FIRMA_DIGITAL = "informe_confidencial.txt.sig";

    // Contraseñas (En un caso real, se pedirían por consola)
    // Estas deben coincidir con las que usaste al crear el keystore con keytool
    private static final String PASS_KEYSTORE = "passGlobal";
    private static final String PASS_CLAVE_TECNICO = "passTecnico";

    // Contraseña compartida para el cifrado simétrico (PBE)
    private static final String PASS_COMPARTIDO_PBE = "SecretoIndustrial2025";

    public static void main(String[] args) {
        try {

            System.out.println("   INICIANDO SISTEMA SEGURO DE INFORMES (JCA)    ");
            System.out.println("\n");

            // PASO 0: Carga de keystore

            System.out.println("\n[SISTEMA] Cargando almacén de claves...");
            File kfile = new File(FICHERO_KEYSTORE);
            String rutaKeystore = FICHERO_KEYSTORE;

            if (!kfile.exists()) {
                // Intentar buscar en el subdirectorio jca/
                File kfileSub = new File("jca/" + FICHERO_KEYSTORE);
                if (kfileSub.exists()) {
                    kfile = kfileSub;
                    rutaKeystore = kfile.getPath();
                    System.out.println("[SISTEMA] Keystore encontrado en: " + rutaKeystore);
                } else {
                    System.err.println("ERROR FATAL: No se encuentra " + FICHERO_KEYSTORE);
                    System.err.println("Ejecuta los comandos de keytool en la terminal primero.");
                    return;
                }
            }

            GestorKeyStore gestor = new GestorKeyStore(rutaKeystore, PASS_KEYSTORE);
            System.out.println("[SISTEMA] Keystore cargado correctamente.");

            // Crear un informe de prueba si no existe
            if (!new File(INFORME_ORIGINAL).exists()) {
                Files.writeString(Paths.get(INFORME_ORIGINAL),
                        "ESTE ES UN INFORME DE ALTA SEGURIDAD.\nCONTENIDO CONFIDENCIAL DEL PROYECTO JCA.");
                System.out.println("[SISTEMA] Informe de prueba creado: " + INFORME_ORIGINAL);
            }

            // PASO 1: ROL TÉCNICO (Firma y Cifrado)

            System.out.println("\n>>> INICIANDO SESIÓN: TÉCNICO");
            Tecnico tecnico = new Tecnico(gestor);

            // 1.1 Login (Hash)
            // Usuario: tecnico, Pass: 1234 (Según definimos en Tecnico.java)
            if (tecnico.login("tecnico", "1234")) {

                // 1.2 Firma Digital (Integridad + No Repudio)
                // Requiere la contraseña específica de su clave privada
                byte[] firma = tecnico.firmarInforme(INFORME_ORIGINAL, PASS_CLAVE_TECNICO);

                // 1.3 Cifrado (Confidencialidad)
                // Cifra el informe y guarda la firma
                tecnico.generarPaqueteSeguro(INFORME_ORIGINAL, firma, PASS_COMPARTIDO_PBE);

                System.out.println(">>> TÉCNICO: Proceso finalizado. Archivos seguros generados.");
            } else {
                System.err.println(">>> TÉCNICO: Fallo de autenticación.");
                return;
            }

            // Simulación de transferencia...
            System.out.println("\n... Transmitiendo archivos a través de la red ...");
            Thread.sleep(1000);

            // PASO 2: ROL AUDITOR (Descifrado y Verificación)

            System.out.println("\n>>> INICIANDO SESIÓN: AUDITOR");
            Auditor auditor = new Auditor(gestor);

            // 2.1 Login (Hash)
            // Usuario: auditor, Pass: auditor (Según definimos en Auditor.java)
            if (auditor.login("auditor", "auditor")) {

                // 2.2 Descifrado (Confidencialidad)
                // Usa la contraseña compartida PBE
                byte[] datosDescifrados = auditor.descifrarInforme(INFORME_CIFRADO, PASS_COMPARTIDO_PBE);

                // Mostrar contenido (Solo para demostrar que funcionó)
                System.out.println(
                        "[AUDITOR] Contenido visualizado: " + new String(datosDescifrados).split("\n")[0] + "...");

                // 2.3 Verificación de Firma (Autenticidad)
                // Usa el certificado público del técnico extraído del Keystore
                boolean esAutentico = auditor.verificarAutenticidad(datosDescifrados, FIRMA_DIGITAL);

                if (esAutentico) {
                    System.out.println("\n[CONCLUSIÓN] El informe es ÍNTEGRO y proviene del TÉCNICO autorizado.");
                } else {
                    System.err.println("\n[ALERTA] El informe ha sido manipulado o la firma es falsa.");
                }
            }

            // PASO 3: OPCIONAL - FIRMA EMBEBIDA

            System.out.println("\n>>> [OPCIONAL] PRUEBA DE FIRMA EMBEBIDA");

            // Tecnico genera paquete embebido
            // Re-autenticamos o asumimos sesión (en este simple main, usamos el objeto
            // tecnico ya creado)
            if (tecnico != null) { // Asumimos que sigue logueado o reusamos objeto
                byte[] firma = tecnico.firmarInforme(INFORME_ORIGINAL, PASS_CLAVE_TECNICO);
                tecnico.generarPaqueteEmbebido(INFORME_ORIGINAL, firma, PASS_COMPARTIDO_PBE);
            }

            // Auditor verifica paquete embebido
            if (auditor != null) {
                String rutaEmbebido = INFORME_ORIGINAL + ".embebido.enc";
                auditor.verificarPaqueteEmbebido(rutaEmbebido, PASS_COMPARTIDO_PBE);
            }

        } catch (Exception e) {
            System.err.println("\n[EXCEPCIÓN] Ocurrió un error crítico en el sistema:");
            e.printStackTrace();
        }
    }
}