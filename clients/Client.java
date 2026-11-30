import javax.net.ssl.*;
public class Client {
    public static void main(String[] a) throws Exception {
        // args: host port (trust store via -Djavax.net.ssl.trustStore); groups via -Djdk.tls.namedGroups
        String ver = System.getProperty("java.version");
        try {
            SSLContext ctx = SSLContext.getInstance("TLSv1.3"); ctx.init(null, null, null);
            SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket(a[0], Integer.parseInt(a[1]));
            SSLParameters p = s.getSSLParameters(); p.setServerNames(java.util.List.of(new SNIHostName("localhost"))); p.setProtocols(new String[]{"TLSv1.3"}); s.setSSLParameters(p);
            s.startHandshake(); SSLSession ss = s.getSession();
            System.out.println("{\"ok\":true,\"runtime\":\"java " + ver + "\",\"version\":\"" + ss.getProtocol() + "\",\"cipher\":\"" + ss.getCipherSuite() + "\"}"); s.close();
        } catch (Throwable e) { System.out.println("{\"ok\":false,\"runtime\":\"java " + ver + "\",\"error\":\"" + e.getClass().getSimpleName() + ": " + String.valueOf(e.getMessage()).replace("\"", "'").replace("\n", " ") + "\"}"); }
    }
}
