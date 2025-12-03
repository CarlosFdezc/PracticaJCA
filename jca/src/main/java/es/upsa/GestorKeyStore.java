package es.upsa;

import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;

public class GestorKeyStore {

    private KeyStore keyStore;

    public GestorKeyStore(String rutaKeyStore, String passwordKeyStore) throws Exception {
        this.keyStore = KeyStore.getInstance("JKS");
        try (FileInputStream fis = new FileInputStream(rutaKeyStore)) {
            this.keyStore.load(fis, passwordKeyStore.toCharArray());
        }
    }

    public PrivateKey getClavePrivada(String alias, String password) throws Exception {
        return (PrivateKey) keyStore.getKey(alias, password.toCharArray());
    }

    public X509Certificate getCertificado(String alias) throws Exception {
        return (X509Certificate) keyStore.getCertificate(alias);
    }
}