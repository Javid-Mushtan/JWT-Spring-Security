package com.jwt.practice.service;

import com.jwt.practice.dto.LoginUserDto;
import com.jwt.practice.dto.RegisterUserDto;
import com.jwt.practice.dto.VerifyUserDto;
import com.jwt.practice.model.User;
import com.jwt.practice.repository.UserRepository;
import jakarta.mail.MessagingException;
import lombok.AllArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.Optional;
import java.util.Random;

@Service
@AllArgsConstructor
public class AuthenticationService {
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final EmailService emailService;

    public User signup(RegisterUserDto registerUserDto) {
        User user = new User();
        user.setUsername(registerUserDto.getUsername());
        user.setPassword(passwordEncoder.encode(registerUserDto.getPassword()));
        user.setEmail(registerUserDto.getEmail());
        user.setVerificationCode(generateVerificationCode());
        user.setVerificationCodeExpiresAt(LocalDateTime.now().plusMinutes(15));
        user.setEnabled(false);
        sendVerificationEmail(user);
        return userRepository.save(user);
    }

    public User authenticate(LoginUserDto loginUserDto) {
        User user = userRepository.findByEmail(loginUserDto.getEmail())
                .orElseThrow(() -> new RuntimeException("Username not found"));

        if(!user.isEnabled()) {
            throw new RuntimeException("Account not verified. Please verify your account");
        }

        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        loginUserDto.getEmail(),
                        loginUserDto.getPassword()
                )
        );

        return user;
    }

    public void verifyUser(VerifyUserDto verifyUserDto) {
        Optional<User> optionalUser = userRepository.findByEmail(verifyUserDto.getEmail());
        if(optionalUser.isPresent()) {
            User user = optionalUser.get();
            if(user.getVerificationCodeExpiresAt().isBefore(LocalDateTime.now())) {
                throw new RuntimeException("Verification code expired");
            }
            if(user.getVerificationCodeExpiresAt().equals(verifyUserDto.getVerificationCode())) {
                user.setEnabled(true);
                user.setVerificationCode(null);
                user.setVerificationCodeExpiresAt(null);
                userRepository.save(user);
            } else {
                throw new RuntimeException("Invalid verification code");
            }
        } else {
            throw new RuntimeException("User not found");
        }
    }

    public void resendVerificationCode(String email) {
        Optional<User> optionalUser = userRepository.findByEmail(email);
        if(optionalUser.isPresent()) {
            User user = optionalUser.get();
            if(user.isEnabled()) {
                throw new RuntimeException("Account is already verified");
            }
            user.setVerificationCode(generateVerificationCode());
            user.setVerificationCodeExpiresAt(LocalDateTime.now().plusMinutes(60));
            sendVerificationEmail(user);
            userRepository.save(user);
        } else {
            throw new RuntimeException("User not found");
        }
    }

    public void sendVerificationEmail(User user) {
        String subject = "Verification Code";
        String verificationCode = user.getVerificationCode();
        String htmlMessage = "<!DOCTYPE html>"
                + "<html>"
                + "<head>"
                + "    <meta charset=\"UTF-8\">"
                + "    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">"
                + "    <title>Account Verification</title>"
                + "    <style>"
                + "        body { font-family: Arial, sans-serif; margin: 0; padding: 0; background-color: #f5f5f5; }"
                + "        .container { max-width: 600px; margin: 0 auto; background-color: #ffffff; }"
                + "        .header { background-color: #087bff; padding: 20px; text-align: center; }"
                + "        .header h1 { color: white; margin: 0; }"
                + "        .content { padding: 30px; }"
                + "        .code-box { background-color: #f8f9fa; padding: 25px; border-radius: 8px; "
                + "                   text-align: center; margin: 20px 0; border: 2px dashed #087bff; }"
                + "        .verification-code { font-size: 32px; font-weight: bold; "
                + "                           color: #087bff; letter-spacing: 5px; margin: 15px 0; }"
                + "        .instructions { color: #666; line-height: 1.6; font-size: 16px; }"
                + "        .footer { background-color: #f1f1f1; padding: 20px; text-align: center; "
                + "                color: #777; font-size: 14px; }"
                + "        .button { display: inline-block; background-color: #087bff; color: white; "
                + "                padding: 12px 30px; text-decoration: none; border-radius: 5px; "
                + "                font-weight: bold; margin-top: 20px; }"
                + "        .note { background-color: #fff8e1; padding: 15px; border-radius: 5px; "
                + "              border-left: 4px solid #ffc107; margin: 20px 0; }"
                + "    </style>"
                + "</head>"
                + "<body>"
                + "    <div class=\"container\">"
                + "        <div class=\"header\">"
                + "            <h1>Verify Your Account</h1>"
                + "        </div>"
                + "        <div class=\"content\">"
                + "            <h2>Hello " + user.getUsername() + "!</h2>"
                + "            <p class=\"instructions\">"
                + "                Thank you for registering with us. To complete your account setup, "
                + "                please use the verification code below."
                + "            </p>"
                + "            <div class=\"code-box\">"
                + "                <p style=\"color: #555; margin-bottom: 10px;\">Your verification code:</p>"
                + "                <div class=\"verification-code\">" + verificationCode + "</div>"
                + "                <p style=\"color: #888; font-size: 14px; margin-top: 10px;\">"
                + "                    This code will expire in 15 minutes"
                + "                </p>"
                + "            </div>"
                + "            <div class=\"note\">"
                + "                <p style=\"margin: 0; color: #333;\">"
                + "                    <strong>Note:</strong> If you didn't request this code, "
                + "                    please ignore this email or contact our support team."
                + "                </p>"
                + "            </div>"
                + "            <p class=\"instructions\">"
                + "                Enter this code in the verification field on our website "
                + "                or click the button below to verify automatically."
                + "            </p>"
                + "            <a href=\"https://yourapp.com/verify?code=" + verificationCode + "&email="
                + user.getEmail() + "\" class=\"button\">"
                + "                Verify My Account"
                + "            </a>"
                + "        </div>"
                + "        <div class=\"footer\">"
                + "            <p>© 2024 Your Company Name. All rights reserved.</p>"
                + "            <p>"
                + "                Need help? <a href=\"mailto:support@yourapp.com\" style=\"color: #087bff;\">"
                + "                Contact Support</a>"
                + "            </p>"
                + "            <p style=\"font-size: 12px; color: #999; margin-top: 10px;\">"
                + "                This is an automated message, please do not reply to this email."
                + "            </p>"
                + "        </div>"
                + "    </div>"
                + "</body>"
                + "</html>";

        // Plain text version for email clients that don't support HTML
        String plainTextMessage = "Welcome to our app!\n\n"
                + "Your account verification code is: " + verificationCode + "\n\n"
                + "Please enter this code on the verification page to complete your registration.\n"
                + "This code will expire in 15 minutes.\n\n"
                + "If you didn't request this code, please ignore this email.\n\n"
                + "Best regards,\n"
                + "Your App Team";

        try {
            emailService.sendVerificationEmail(user.getEmail(), subject,htmlMessage);
        } catch (MessagingException e) {
            throw new RuntimeException(e);
        }
    }

    private String generateVerificationCode() {
        Random random = new Random();
        int code = random.nextInt(900000) + 100000;
        return String.valueOf(code);
    }
}
