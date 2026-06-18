package com.example.exambuddy.controller;

import com.example.exambuddy.service.CookieService;
import com.example.exambuddy.service.FirebaseAuthService;
import com.example.exambuddy.service.UserService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.io.IOException;
import java.net.URLDecoder;
import java.net.URLEncoder;

@Component
public class AutoLoginFilter extends OncePerRequestFilter {
    private static final Logger logger = LoggerFactory.getLogger(AutoLoginFilter.class);

    @Autowired
    private UserService userService;
    @Autowired
    private CookieService cookieService;
    @Autowired
    private FirebaseAuthService authService;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        try {
            String requestURI = request.getRequestURI();

            // 1. Bỏ qua các đường dẫn không cần xử lý
            if (requestURI.equals("/logout") || requestURI.equals("/payos_transfer_handler")) {
                filterChain.doFilter(request, response);
                return; // Kết thúc sớm
            }

            HttpSession session = request.getSession(false);
            boolean isLoggedIn = (session != null && session.getAttribute("loggedInUser") != null);

            // 2. Nếu chưa đăng nhập, thử auto-login bằng cookie
            if (!isLoggedIn) {
                String username = cookieService.getCookie(request, "rememberedUsername");
                String password = cookieService.getCookie(request, "rememberedPassword");

                if (username != null && password != null) {
                    // Sử dụng get() thay cho join() để xử lý exception tốt hơn
                    boolean isAuthenticated = authService.authenticate(
                            URLDecoder.decode(username, "UTF-8"),
                            URLDecoder.decode(password, "UTF-8")
                    ).get(); // Dùng .get() sẽ ném ra exception nếu có lỗi, khối catch sẽ bắt được

                    if (isAuthenticated) {
                        session = request.getSession(true); // Tạo session mới
                        session.setAttribute("loggedInUser", username);
                        session.setAttribute("urlimg", UserService.getAvatarUrlByUsername(username));
                        // Không cần set lại cookie "noname" ở đây nếu không có mục đích đặc biệt
                    }
                }
            }

            // 3. Cuối cùng, cho request đi tiếp
            filterChain.doFilter(request, response);

        } catch (Exception e) {
            logger.error("Lỗi nghiêm trọng trong AutoLoginFilter cho request {}:", request.getRequestURI(), e);
            // Có thể chuyển hướng đến trang lỗi thay vì để trang trắng
            // response.sendRedirect("/error-page");
        }
    }
}
