package es.upsa;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.security.SecureRandom;
import java.security.Security;
import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.CipherOutputStream;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public class UtilidadCifrado {

    // Registramos el proveedor Bouncy Castle estáticamente para asegurar que esté
    // disponible
    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    // Algoritmo robusto: PBE con Hash SHA256 y cifrado AES de 256 bits
    // Justificación para el informe: Mucho más seguro que MD5+DES.
    private static final String ALGORITMO = "PBEWithSHA256And256BitAES-CBC-BC";
    private static final int ITERACIONES = 1000; // Aumenta la dificultad contra fuerza bruta [cite: 1568]

    /**
     * Cifra un fichero usando una contraseña.
     * Genera un SALT aleatorio y lo guarda al inicio del fichero cifrado.
     */
    public static void cifrarFichero(String rutaEntrada, String rutaSalida, String password) throws Exception {
        // 1. Generar un Salt aleatorio (8 bytes)
        // El salt es necesario para evitar ataques de diccionario [cite: 1565]
        byte[] salt = new byte[8];
        SecureRandom sr = new SecureRandom();
        sr.nextBytes(salt);

        // 2. Derivar la clave a partir del password y el salt
        PBEKeySpec keySpec = new PBEKeySpec(password.toCharArray());
        SecretKeyFactory factory = SecretKeyFactory.getInstance(ALGORITMO, "BC");
        SecretKey key = factory.generateSecret(keySpec);

        // 3. Configurar parámetros PBE
        PBEParameterSpec paramSpec = new PBEParameterSpec(salt, ITERACIONES);

        // 4. Inicializar el Cifrador
        Cipher cipher = Cipher.getInstance(ALGORITMO, "BC");
        cipher.init(Cipher.ENCRYPT_MODE, key, paramSpec);

        // 5. Escribir el fichero cifrado
        // IMPORTANTE: Escribimos primero el SALT para poder leerlo al descifrar
        try (FileInputStream fis = new FileInputStream(rutaEntrada);
                FileOutputStream fos = new FileOutputStream(rutaSalida)) {

            fos.write(salt); // Cabecera del fichero con el salt

            // Usamos CipherOutputStream para cifrar al vuelo (streaming)
            try (CipherOutputStream cos = new CipherOutputStream(fos, cipher)) {
                byte[] buffer = new byte[1024];
                int bytesRead;
                while ((bytesRead = fis.read(buffer)) != -1) {
                    cos.write(buffer, 0, bytesRead);
                }
            }
        }
        System.out.println("[INFO] Fichero cifrado guardado en: " + rutaSalida);
    }

    /**
     * Descifra un fichero usando una contraseña.
     * Lee el SALT del inicio del fichero para regenerar la clave correcta.
     */
    public static byte[] descifrarFichero(String rutaEntrada, String password) throws Exception {
        try (FileInputStream fis = new FileInputStream(rutaEntrada)) {

            // 1. Leer el Salt almacenado al inicio (los primeros 8 bytes)
            byte[] salt = new byte[8];
            if (fis.read(salt) < 8) {
                throw new IllegalArgumentException("El fichero es demasiado corto o está dañado.");
            }

            // 2. Regenerar la misma clave con el password y el salt leído
            PBEKeySpec keySpec = new PBEKeySpec(password.toCharArray());
            SecretKeyFactory factory = SecretKeyFactory.getInstance(ALGORITMO, "BC");
            SecretKey key = factory.generateSecret(keySpec);
            PBEParameterSpec paramSpec = new PBEParameterSpec(salt, ITERACIONES);

            // 3. Inicializar descifrado
            Cipher cipher = Cipher.getInstance(ALGORITMO, "BC");
            cipher.init(Cipher.DECRYPT_MODE, key, paramSpec);

            // 4. Descifrar el contenido
            try (CipherInputStream cis = new CipherInputStream(fis, cipher)) {
                return cis.readAllBytes(); // Java 9+
            }
        }
    }
}