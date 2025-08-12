package com.service.auth.controllers;

import com.service.auth.dto.LoginDto;
import com.service.auth.dto.RegisterUserDto;
import com.service.auth.entities.User;
import com.service.auth.services.JWTService;
import com.service.auth.services.MyUserService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthenticationManager authenticationManager;
    private final MyUserService userService;
    private final JWTService jwtService;


    @PostMapping("/login")
    public String login(@RequestBody LoginDto request) {
        Authentication auth = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword())
        );
        if (auth.isAuthenticated()) return jwtService.generateToken(request);
        return "Not Authenticated";
    }

    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody @Valid RegisterUserDto dto) throws Exception {
        User savedUser = userService.createUser(dto);
        return ResponseEntity.ok("User registered successfully with username: " + savedUser.getUsername());
    }

    @PostMapping("/getUser")
    public String getEmailHandler(@RequestHeader("Authorization") String authHeader) throws Exception {
        // Ensure header exists and starts with Bearer
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            String token = authHeader.substring(7); // Remove "Bearer "
            return jwtService.getUserFromToken(token);
        } else {
            return "Token is not present";
        }
    }

}
