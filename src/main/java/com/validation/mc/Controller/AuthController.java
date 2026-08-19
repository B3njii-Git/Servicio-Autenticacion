package com.validation.mc.Controller;

import com.validation.mc.DTO.LoginDTO;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/auth")
public class AuthController {

    @Value("${jwt.secret}")
    private String secretString;

    private Key getSigningKey() {
        // Convierte el texto plano de la variable de entorno en una llave criptográfica segura para HS256
        return Keys.hmacShaKeyFor(secretString.getBytes(StandardCharsets.UTF_8));
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginDTO request) {
        
        // 1. Validar contra tu "base de datos" (simulado para el ejemplo)
        if ("admin".equals(request.getUsername()) && "123456".equals(request.getPassword())) {
            
            // 2. Definir los claims del OIDC / JWT (Identidad y permisos)
            Map<String, Object> claims = new HashMap<>();
            claims.put("email", "admin@tuempresa.com");
            claims.put("role", "ROLE_ADMIN");

            // 3. Generar el Token JWT (El equivalente al ID Token / Access Token OIDC)
            String token = Jwts.builder()
                    .setClaims(claims)
                    .setSubject(request.getUsername()) // El usuario autenticado
                    .setIssuedAt(new Date(System.currentTimeMillis()))
                    .setExpiration(new Date(System.currentTimeMillis() + 1000 * 60 * 60 * 10)) // 10 horas
                    .signWith(getSigningKey()) // JJWT infiere HS256 automáticamente de la llave
                    .compact();
                    
            // 4. Devolver el token al cliente
            Map<String, String> response = new HashMap<>();
            response.put("access_token", token);
            response.put("token_type", "Bearer");

            return ResponseEntity.ok(response);
        }

        // Si las credenciales fallan
        return ResponseEntity.status(401).body("Credenciales inválidas");
    }
}