package es.upsa;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.HashMap;
import java.util.Map;

import org.bouncycastle.util.encoders.Hex;

public class Tecnico {

    // "Base de datos" simulada de usuarios y Hashes (SHA-256)
    // Requisito: "Se compara con una base de datos local de hashes válidos" [cite:
    // 3157]
    private static final Map<String, String> DB_USUARIOS = new HashMap<>();
    private boolean autenticado = false;
    private GestorKeyStore gestorKeyStore;

    static {
        // Ejemplo: Usuario 'tecnico' con password '1234' hasheado en SHA-256
        // Puedes generar este hash en:
        // https://emn178.github.io/online-tools/sha256.html
        DB_USUARIOS.put("tecnico", "03ac674216f3e15c761ee1a5e255f067953623c8b388b4459e13f978d7c846f4");
    }

    public Tecnico(GestorKeyStore gestor) {
        this.gestorKeyStore = gestor;
    }

    /**
     * FASE 1: Autenticación [cite: 3154]
     * Comprueba si la contraseña introducida coincide con el hash almacenado.
     */
    public boolean login(String usuario, String passwordClaro) {
        try {
            // 1. Hashear la contraseña introducida
            MessageDigest md = MessageDigest.getInstance("SHA-256"); // Usamos SHA-256 (más seguro que MD5) [cite: 1542]
            md.update(passwordClaro.getBytes());
            byte[] digest = md.digest();

            // 2. Convertir a Hexadecimal para comparar con la "BD"
            String hashGenerado = Hex.toHexString(digest);

            // 3. Comparar
            String hashAlmacenado = DB_USUARIOS.get(usuario);

            if (hashAlmacenado != null && hashAlmacenado.equals(hashGenerado)) {
                this.autenticado = true;
                System.out.println("[INFO] Técnico autenticado correctamente.");
                return true;
            }
        } catch (Exception e) {
            System.err.println("Error en autenticación: " + e.getMessage());
        }
        System.err.println("[ERROR] Credenciales incorrectas.");
        return false;
    }

    /**
     * FASE 2: Firma Digital [cite: 3159]
     * Firma el contenido de un fichero usando la clave privada del KeyStore.
     * * @param rutaFichero Ruta del archivo a firmar.
     * 
     * @param passwordClavePrivada Contraseña específica de la clave privada
     *                             (requisito de seguridad).
     * @return Bytes de la firma digital.
     */
    public byte[] firmarInforme(String rutaFichero, String passwordClavePrivada) throws Exception {
        if (!autenticado) {
            throw new SecurityException("Debe autenticarse primero.");
        }

        System.out.println("[INFO] Iniciando firma del documento...");

        // 1. Recuperar la clave privada del KeyStore usando el Gestor
        // Requisito: "obtenida del keystore mediante su contraseña individual" [cite:
        // 3159]
        PrivateKey clavePrivada = this.gestorKeyStore.getClavePrivada("tecnico", passwordClavePrivada);

        // 2. Instanciar el objeto Signature
        // Usamos SHA256withRSA: Hashing con SHA256 y cifrado del hash con RSA
        Signature firma = Signature.getInstance("SHA256withRSA");

        // 3. Inicializar para firmar
        firma.initSign(clavePrivada);

        // 4. Leer los datos del fichero y pasarlos al objeto Signature
        byte[] datos = Files.readAllBytes(Paths.get(rutaFichero));
        firma.update(datos);

        // 5. Generar la firma
        byte[] firmaDigital = firma.sign();

        System.out
                .println("[INFO] Documento firmado correctamente. Longitud firma: " + firmaDigital.length + " bytes.");
        return firmaDigital;
    }

    /**
     * FASE 3: Cifrado del Informe
     * Toma el informe original y la firma, y genera archivos cifrados.
     * * @param rutaInformeOriginal Ruta del PDF/Doc original.
     * 
     * @param firma              Bytes de la firma generada en el paso anterior.
     * @param passwordCompartida Contraseña acordada con el auditor.
     */
    public void generarPaqueteSeguro(String rutaInformeOriginal, byte[] firma, String passwordCompartida) {
        try {
            // 1. Cifrar el informe original
            // El resultado será "informe.pdf.enc" (ejemplo)
            String rutaInformeCifrado = rutaInformeOriginal + ".enc";
            UtilidadCifrado.cifrarFichero(rutaInformeOriginal, rutaInformeCifrado, passwordCompartida);

            // 2. Guardar la firma digital en disco (también podrías cifrarla si quisieras,
            // pero la firma suele ser pública para verificar).
            // Aquí simplemente la guardamos en un fichero .sig
            String rutaFirma = rutaInformeOriginal + ".sig";
            java.nio.file.Files.write(java.nio.file.Paths.get(rutaFirma), firma);

            System.out.println("[INFO] Paquete seguro generado.");
            System.out.println(" -> Informe cifrado: " + rutaInformeCifrado);
            System.out.println(" -> Firma digital: " + rutaFirma);

        } catch (Exception e) {
            System.err.println("[ERROR] Fallo al generar el paquete seguro: " + e.getMessage());
            e.printStackTrace();
        }
    }

    /**
     * OPCIONAL: Firma Embebida
     * Genera un único archivo cifrado que contiene: [LongitudFirma (4 bytes)] +
     * [Firma] + [Contenido]
     */
    public void generarPaqueteEmbebido(String rutaInformeOriginal, byte[] firma, String passwordCompartida) {
        try {
            System.out.println("[INFO] Generando paquete con FIRMA EMBEBIDA...");

            // 1. Leer contenido original
            byte[] contenido = Files.readAllBytes(Paths.get(rutaInformeOriginal));

            // 2. Crear estructura: [Len][Firma][Contenido]
            java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
            java.io.DataOutputStream dos = new java.io.DataOutputStream(baos);

            dos.writeInt(firma.length); // 4 bytes
            dos.write(firma);
            dos.write(contenido);

            byte[] paqueteCompleto = baos.toByteArray();

            // 3. Guardar temporalmente para cifrar (o cifrar en memoria si UtilidadCifrado
            // lo soportara)
            String rutaTemp = rutaInformeOriginal + ".tmp";
            Files.write(Paths.get(rutaTemp), paqueteCompleto);

            // 4. Cifrar el paquete completo
            String rutaSalida = rutaInformeOriginal + ".embebido.enc";
            UtilidadCifrado.cifrarFichero(rutaTemp, rutaSalida, passwordCompartida);

            // Limpieza
            Files.delete(Paths.get(rutaTemp));

            System.out.println("[INFO] Paquete EMBEBIDO generado: " + rutaSalida);

        } catch (Exception e) {
            System.err.println("[ERROR] Fallo al generar paquete embebido: " + e.getMessage());
            e.printStackTrace();
        }
    }

}