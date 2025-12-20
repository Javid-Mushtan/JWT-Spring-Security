package com.jwt.practice.dto;

import lombok.*;

@Getter
@Setter
public class VerifyUserDto {
    private String email;
    private String verificationCode;
}