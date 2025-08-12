package com.service.auth.services;

import com.service.auth.dto.LoginDto;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

@Service
@Slf4j
public class JWTService {

    @Value("${jwt.private-key}")
    private String privateKeyStr;
    @Value("${jwt.public-key}")
    private String publicKeyStr;

    public String generateToken(LoginDto dto) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("username", dto.getUsername());
        return Jwts.builder()
                .claims()
                .add(claims)
                .subject(dto.getUsername())
                .issuedAt(new Date(System.currentTimeMillis()))
                .expiration(new Date(System.currentTimeMillis() + 1000 * 60 * 60 * 5))
                .and()
                .signWith(getPrivateKey(), Jwts.SIG.RS256)
                .compact();
    }

    public PrivateKey getPrivateKey() {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(privateKeyStr);
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
            return KeyFactory.getInstance("RSA").generatePrivate(spec);
        } catch (Exception e) {
            throw new RuntimeException("Error loading private key", e);
        }
    }

    private PublicKey getPublicKey() {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(publicKeyStr);
            X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
            return KeyFactory.getInstance("RSA").generatePublic(spec);
        } catch (Exception e) {
            throw new RuntimeException("Error loading public key", e);
        }
    }

    public String extractUsernameFromToken(String token) throws Exception {
        // Check if the token starts with "Bearer " and remove it
        if (token != null && token.startsWith("Bearer ")) {
            token = token.substring(7);
        }

        try {
            Claims claims = Jwts
                    .parser()
                    .verifyWith(getPublicKey())
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();
            return claims.get("username", String.class);
        } catch (Exception e) {
            throw new Exception("invalid token");
        }
    }

    public String getUserFromToken(String token) throws Exception {
        // Check if the token starts with "Bearer " and remove it
        if (token != null && token.startsWith("Bearer ")) {
            token = token.substring(7);
        }

        try {
            Claims claims = Jwts
                    .parser()
                    .verifyWith(getPublicKey())
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();
            return claims.toString();
        } catch (Exception e) {
            throw new Exception("invalid token");
        }
    }
    public boolean validateToken(String token){
        if (token != null && token.startsWith("Bearer ")) {
            token = token.substring(7);
        }

        try {
            Claims claims = Jwts
                    .parser()
                    .verifyWith(getPublicKey())
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();
            return claims!=null;
        } catch (Exception e) {
            log.info(e.getMessage());
        }
        return false;
    }
}
