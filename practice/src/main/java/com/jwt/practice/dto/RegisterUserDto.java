package com.jwt.practice.dto;

import lombok.*;

@Data
public class RegisterUserDto {
    private String email;
    private String password;
    private String username;
}
