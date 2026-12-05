package edu.securefin;

import java.io.IOException;
import java.io.Serializable;
import java.util.List;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.web.filter.OncePerRequestFilter;

@Configuration
class Security {
    record Identity(long id, String role, long version) implements Serializable {}

    @Bean
    PasswordEncoder passwordEncoder() {
        return new Argon2PasswordEncoder(16, 32, 1, 19 * 1024, 2);
    }

    @Bean
    SecurityFilterChain portalSecurityFilterChain(HttpSecurity http, Accounts accounts, PasswordEncoder passwords,
                              Audit audit, AttemptLimits limits) throws Exception {
        String dummyHash = passwords.encode(java.util.UUID.randomUUID().toString());

        http.authenticationManager(authentication -> {
            String identifier = Accounts.normalize(authentication.getName());
            String secret = authentication.getCredentials().toString();
            if (!limits.admitRequest() || identifier.length() > 254 || secret.length() > 256
                    || !limits.acquirePasswordSlot()) {
                throw new BadCredentialsException("Sign-in failed");
            }
            try {
                Accounts.Login login = accounts.findLogin(identifier);
                long key = login == null ? 0 : login.account().id();
                if (!limits.allowed(key)) {
                    throw new BadCredentialsException("Sign-in failed");
                }
                boolean matches = passwords.matches(secret, login == null ? dummyHash : login.hash());
                boolean accepted = matches && login != null && login.account().enabled();
                limits.outcome(key, accepted);
                audit.record(accepted ? key : null, accepted ? "LOGIN_OK" : "LOGIN_DENIED", null);
                if (!accepted) {
                    throw new BadCredentialsException("Sign-in failed");
                }
                Accounts.Account account = login.account();
                Identity identity = new Identity(key, account.role(), account.version());
                return UsernamePasswordAuthenticationToken.authenticated(identity, null,
                        List.of(new SimpleGrantedAuthority("ROLE_" + identity.role())));
            } finally {
                limits.releasePasswordSlot();
            }
        });
        http.authorizeHttpRequests(routes -> routes
                .dispatcherTypeMatchers(jakarta.servlet.DispatcherType.ERROR).permitAll()
                .requestMatchers("/login", "/register", "/site.css").permitAll()
                .requestMatchers("/customer", "/customer/**").hasRole("CUSTOMER")
                .requestMatchers("/admin", "/admin/**").hasRole("ADMIN")
                .requestMatchers("/").authenticated()
                .anyRequest().denyAll());
        http.formLogin(login -> login.loginPage("/login").defaultSuccessUrl("/", true)
                .successHandler((request, response, authentication) -> {
                    request.getSession().setAttribute("signedInAt", System.currentTimeMillis());
                    response.sendRedirect("/");
                }));
        http.sessionManagement(session -> session.sessionFixation(fixation -> fixation.changeSessionId()));
        http.exceptionHandling(errors -> errors.accessDeniedHandler((request, response, failure) -> {
            var authentication = SecurityContextHolder.getContext().getAuthentication();
            Long actor = authentication != null && authentication.getPrincipal() instanceof Identity identity
                    ? identity.id() : null;
            if (limits.admitRequest()) {
                audit.record(actor, "ACCESS_DENIED", null);
            }
            response.sendError(HttpServletResponse.SC_FORBIDDEN);
        }));
        http.logout(logout -> logout.deleteCookies("JSESSIONID")
                .logoutSuccessHandler((request, response, authentication) -> {
                    request.getSession().setAttribute("signedOut", true);
                    response.sendRedirect(request.getContextPath() + "/login");
                }));
        http.headers(headers -> headers.contentSecurityPolicy(csp -> csp.policyDirectives(
                "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")));
        http.addFilterBefore(new OncePerRequestFilter() {
            @Override
            protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                            FilterChain chain) throws ServletException, IOException {
                var authentication = SecurityContextHolder.getContext().getAuthentication();
                if (authentication != null && authentication.getPrincipal() instanceof Identity identity) {
                    var session = request.getSession(false);
                    Object started = session == null ? null : session.getAttribute("signedInAt");
                    if (!(started instanceof Long time) || System.currentTimeMillis() - time >= 3_600_000L
                            || !isCurrent(accounts.state(identity.id(), false), identity)) {
                        if (session != null) {
                            session.invalidate();
                        }
                        SecurityContextHolder.clearContext();
                        response.sendRedirect("/login");
                        return;
                    }
                }
                chain.doFilter(request, response);
            }
        }, AuthorizationFilter.class);
        return http.build();
    }

    static boolean isCurrent(Accounts.Account account, Identity identity) {
        return account != null && account.enabled() && account.version() == identity.version()
                && account.role().equals(identity.role());
    }
}
