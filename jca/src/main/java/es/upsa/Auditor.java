package es.upsa;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.Map;
import org.apache.commons.codec.binary.Hex;

public class Auditor {

    // Simulación de Base de Datos para el Auditor
    // Requisito: Autenticación mediante contraseña hasheada [cite: 1079]
    private static final Map<String, String> DB_AUDITORES = new HashMap<>();
    private boolean autenticado = false;
    private GestorKeyStore gestorKeyStore;

    static {
        // Usuario: "auditor", Password: "auditor" (SHA-256)
        // Hash generado para el ejemplo
        DB_AUDITORES.put("auditor", "c5a62ce3fa7f6d86af0009389ccd815277691ea64da0c5c98e302bb13dd59248");
    }

    public Auditor(GestorKeyStore gestor) {
        this.gestorKeyStore = gestor;
    }

    /**
     * FASE 4.1: Autenticación del Auditor
     */
    public boolean login(String usuario, String passwordClaro) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(passwordClaro.getBytes());
            String hashGenerado = Hex.encodeHexString(digest);

            String hashAlmacenado = DB_AUDITORES.get(usuario);

            if (hashAlmacenado != null && hashAlmacenado.equals(hashGenerado)) {
                this.autenticado = true;
                System.out.println("[INFO] Auditor autenticado correctamente.");
                return true;
            }
        } catch (Exception e) {
            System.err.println("Error en autenticación: " + e.getMessage());
        }
        System.err.println("[ERROR] Credenciales de auditor incorrectas.");
        return false;
    }

    /**
     * FASE 4.2: Descifrado del Informe
     * Utiliza la contraseña compartida para recuperar el archivo original.
     */
    public byte[] descifrarInforme(String rutaFicheroCifrado, String passwordCompartida) throws Exception {
        if (!autenticado)
            throw new SecurityException("Auditor no autenticado.");

        System.out.println("[INFO] Auditor intentando descifrar el informe...");

        // Reutilizamos la lógica centralizada en UtilidadCifrado
        // Esto cumple con el requisito de usar el mismo algoritmo y parámetros (Salt)
        // [cite: 1081]
        byte[] contenidoDescifrado = UtilidadCifrado.descifrarFichero(rutaFicheroCifrado, passwordCompartida);

        System.out.println("[INFO] Informe descifrado con éxito.");
        return contenidoDescifrado;
    }

    /**
     * FASE 4.3: Verificación de Firma Digital
     * Comprueba que el informe descifrado corresponde realmente al Técnico.
     * * @param datosDocumento Los bytes del documento original (ya descifrado).
     * 
     * @param rutaFicheroFirma La ruta al archivo .sig que contiene la firma.
     * @return true si la firma es válida.
     */
    public boolean verificarAutenticidad(byte[] datosDocumento, String rutaFicheroFirma) throws Exception {
        if (!autenticado)
            throw new SecurityException("Auditor no autenticado.");

        System.out.println("[INFO] Verificando firma digital del Técnico...");

        // 1. Obtener el Certificado Público del Técnico del KeyStore global
        // Requisito: "Verifica la firma... usando el certificado del técnico" [cite:
        // 1084]
        // El alias "tecnico" debe coincidir con el que usamos al crear el KeyStore
        X509Certificate certificadoTecnico = this.gestorKeyStore.getCertificado("tecnico");
        if (certificadoTecnico == null) {
            throw new Exception("No se encontró el certificado del técnico en el almacén.");
        }

        // 2. Instanciar Signature con el mismo algoritmo usado para firmar
        Signature verificador = Signature.getInstance("SHA256withRSA");

        // 3. Inicializar en modo VERIFICACIÓN con la Clave Pública del certificado
        // Referencia teórica: "initVerify() Inicializa un objeto Signature con una
        // clave pública" [cite: 2887]
        verificador.initVerify(certificadoTecnico.getPublicKey());

        // 4. Cargar los datos ORIGINALES (el documento descifrado)
        verificador.update(datosDocumento);

        // 5. Leer los bytes de la firma digital desde el archivo .sig
        byte[] firmaBytes = Files.readAllBytes(Paths.get(rutaFicheroFirma));

        // 6. Verificar
        boolean esValido = verificador.verify(firmaBytes);

        if (esValido) {
            System.out.println("[EXITO] La firma es VÁLIDA. El documento es auténtico e íntegro.");
        } else {
            System.err.println("[PELIGRO] La firma NO ES VÁLIDA. El documento ha sido alterado o no es del técnico.");
        }

        return esValido;
    }

    /**
     * OPCIONAL: Verifica un paquete con firma embebida.
     * Descifra -> Separa [Len][Firma][Contenido] -> Verifica
     */
    public boolean verificarPaqueteEmbebido(String rutaPaqueteCifrado, String passwordCompartida) throws Exception {
        if (!autenticado)
            throw new SecurityException("Auditor no autenticado.");

        System.out.println("[INFO] Procesando paquete EMBEBIDO...");

        // 1. Descifrar el paquete completo
        byte[] paqueteDescifrado = UtilidadCifrado.descifrarFichero(rutaPaqueteCifrado, passwordCompartida);

        // 2. Leer estructura
        java.io.ByteArrayInputStream bais = new java.io.ByteArrayInputStream(paqueteDescifrado);
        java.io.DataInputStream dis = new java.io.DataInputStream(bais);

        int lenFirma = dis.readInt();
        byte[] firma = new byte[lenFirma];
        dis.readFully(firma);

        // El resto es el contenido
        byte[] contenido = new byte[paqueteDescifrado.length - 4 - lenFirma];
        dis.readFully(contenido);

        System.out.println("[INFO] Paquete separado. Longitud firma: " + lenFirma + ", Contenido: " + contenido.length
                + " bytes.");

        // 3. Verificar Firma (Reutilizamos lógica pero adaptada a memoria)
        X509Certificate certificadoTecnico = this.gestorKeyStore.getCertificado("tecnico");
        Signature verificador = Signature.getInstance("SHA256withRSA");
        verificador.initVerify(certificadoTecnico.getPublicKey());
        verificador.update(contenido);

        boolean esValido = verificador.verify(firma);

        if (esValido) {
            System.out.println("[EXITO] Firma EMBEBIDA VÁLIDA. Contenido recuperado: "
                    + new String(contenido).split("\n")[0] + "...");
        } else {
            System.err.println("[PELIGRO] Firma EMBEBIDA INVÁLIDA.");
        }

        return esValido;
    }
}