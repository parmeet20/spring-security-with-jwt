package com.service.auth.services;

import com.service.auth.dto.RegisterUserDto;
import com.service.auth.entities.User;
import com.service.auth.repo.UserRepo;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class MyUserService implements UserDetailsService {

    private final UserRepo repo;
    private final PasswordEncoder encoder;

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        User user = repo.findByUsername(username);
        if (user == null) throw new UsernameNotFoundException("user not found");
        return new UserPrincipal(user);
    }

    public User createUser(RegisterUserDto dto) throws Exception {
        User exits = repo.findByUsername(dto.getUsername());
        if (exits!=null)throw new RuntimeException("User already exists");
        User usr = User
                .builder()
                .username(dto.getUsername())
                .email(dto.getEmail())
                .password(encoder.encode(dto.getPassword()))
                .build();
        repo.save(usr);
        return usr;
    }
}
