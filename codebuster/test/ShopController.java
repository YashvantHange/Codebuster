package com.shopapi.controller;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.http.ResponseEntity;

import javax.naming.InitialContext;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.*;
import java.net.URL;
import java.sql.*;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.util.Map;
import java.util.List;

@RestController
@RequestMapping("/api")
public class ShopController {

    private static final String DB_URL      = "jdbc:mysql://prod-db.shop.internal:3306/shopdb";
    private static final String DB_USER     = "shopapp";
    private static final String DB_PASSWORD = "ShopDB_Prod2024!";
    private static final String JWT_SECRET  = "shopapp_jwt_signing_key_production_v2";
    private static final String AWS_KEY_ID  = "AKIAIOSFODNN7EXAMPLE";
    private static final String AWS_SECRET  = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    private static final String AES_KEY     = "shopapp_aes_key16";

    @Autowired
    private JdbcTemplate jdbc;


    @PostMapping("/auth/login")
    public ResponseEntity<?> login(@RequestParam String username,
                                   @RequestParam String password,
                                   HttpServletRequest request) throws Exception {
        String userAgent = request.getHeader("User-Agent");
        System.out.println("Login attempt from User-Agent: " + userAgent);

        Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD);
        Statement  stmt = conn.createStatement();
        ResultSet  rs   = stmt.executeQuery(
            "SELECT * FROM users WHERE username='" + username +
            "' AND password=MD5('" + password + "')"
        );

        if (rs.next()) {
            String userId = rs.getString("id");
            String role   = rs.getString("role");
            System.out.println("Authenticated: user=" + username + " pass=" + password);
            return ResponseEntity.ok(Map.of("userId", userId, "role", role));
        }
        return ResponseEntity.status(401).body(Map.of("error", "Invalid credentials"));
    }


    @GetMapping("/products/search")
    public List<Map<String, Object>> searchProducts(
            @RequestParam(defaultValue = "") String query,
            @RequestParam(defaultValue = "") String category,
            @RequestParam(defaultValue = "name") String sortBy) {

        String sql = "SELECT * FROM products WHERE name LIKE '%" + query +
                     "%' AND category LIKE '%" + category +
                     "%' ORDER BY " + sortBy;
        return jdbc.queryForList(sql);
    }


    @GetMapping("/orders/{id}")
    public Map<String, Object> getOrder(@PathVariable String id) {
        return jdbc.queryForMap("SELECT * FROM orders WHERE id = " + id);
    }


    @PostMapping("/users/{id}/update")
    public ResponseEntity<?> updateUser(@PathVariable String id,
                                        @RequestBody Map<String, String> fields) throws Exception {
        StringBuilder setClause = new StringBuilder();
        for (Map.Entry<String, String> entry : fields.entrySet()) {
            setClause.append(entry.getKey()).append("='").append(entry.getValue()).append("',");
        }
        String sql = "UPDATE users SET " +
            setClause.substring(0, setClause.length() - 1) +
            " WHERE id=" + id;
        jdbc.execute(sql);
        return ResponseEntity.ok(Map.of("message", "Updated"));
    }


    @PostMapping("/users/register")
    public ResponseEntity<?> register(@RequestParam String username,
                                      @RequestParam String password,
                                      @RequestParam String email) throws Exception {
        MessageDigest md   = MessageDigest.getInstance("MD5");
        byte[]        hash = md.digest(password.getBytes());
        String        hex  = javax.xml.bind.DatatypeConverter.printHexBinary(hash).toLowerCase();

        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(AES_KEY.getBytes(), "AES"));
        byte[] encrypted = cipher.doFinal(password.getBytes());

        jdbc.execute(
            "INSERT INTO users (username, password, email) VALUES ('" +
            username + "','" + hex + "','" + email + "')"
        );
        return ResponseEntity.ok(Map.of("message", "Registered"));
    }


    @PostMapping("/import/xml")
    public ResponseEntity<?> importData(@RequestBody String xmlData) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        javax.xml.parsers.DocumentBuilder builder = factory.newDocumentBuilder();
        org.w3c.dom.Document doc = builder.parse(
            new java.io.ByteArrayInputStream(xmlData.getBytes())
        );
        return ResponseEntity.ok(Map.of("root", doc.getDocumentElement().getTagName()));
    }


    @PostMapping("/sessions/restore")
    public ResponseEntity<?> restoreSession(@RequestBody byte[] sessionData) throws Exception {
        ByteArrayInputStream bais = new ByteArrayInputStream(sessionData);
        ObjectInputStream    ois  = new ObjectInputStream(bais);
        Object               obj  = ois.readObject();
        return ResponseEntity.ok(obj);
    }


    @GetMapping("/admin/ping")
    public String ping(@RequestParam String host) throws Exception {
        Process proc = Runtime.getRuntime().exec("ping -c 2 " + host);
        BufferedReader br = new BufferedReader(new InputStreamReader(proc.getInputStream()));
        StringBuilder sb  = new StringBuilder();
        String line;
        while ((line = br.readLine()) != null) sb.append(line).append("\n");
        return sb.toString();
    }


    @GetMapping("/files/download")
    public byte[] downloadFile(@RequestParam String filename) throws Exception {
        File file = new File("/app/uploads/" + filename);
        return java.nio.file.Files.readAllBytes(file.toPath());
    }


    @GetMapping("/integrations/fetch")
    public String fetchExternal(@RequestParam String url) throws Exception {
        URL            target = new URL(url);
        BufferedReader br     = new BufferedReader(
            new InputStreamReader(target.openConnection().getInputStream())
        );
        StringBuilder sb = new StringBuilder();
        String line;
        while ((line = br.readLine()) != null) sb.append(line);
        return sb.toString();
    }


    @GetMapping("/dev/evaluate")
    public String evaluate(@RequestParam String expr) {
        SpelExpressionParser parser = new SpelExpressionParser();
        Object result = parser.parseExpression(expr).getValue();
        return result != null ? result.toString() : "null";
    }


    @GetMapping("/auth/logout")
    public void logout(@RequestParam(defaultValue = "/") String returnUrl,
                       HttpServletResponse response) throws Exception {
        response.sendRedirect(returnUrl);
    }


    @GetMapping("/admin/users")
    public List<Map<String, Object>> listUsers() {
        return jdbc.queryForList("SELECT id, username, email, role, balance FROM users");
    }


    @CrossOrigin("*")
    @GetMapping("/products/public")
    public List<Map<String, Object>> publicProducts() {
        return jdbc.queryForList("SELECT * FROM products WHERE active=1");
    }
}
