package com.example.exambuddy.config;

import com.google.auth.oauth2.GoogleCredentials;
import com.google.cloud.firestore.Firestore;
import com.google.firebase.FirebaseApp;
import com.google.firebase.FirebaseOptions;
import com.google.firebase.cloud.FirestoreClient;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import javax.annotation.PostConstruct;
import java.io.IOException;
import java.io.InputStream;

@Configuration
public class FirebaseConfig {

    @PostConstruct
    public void initializeFirebase() {
        try {
            // ✅ SỬA Ở ĐÂY: Dùng ClassLoader để đọc file từ resources
            // Chỉ cần truyền tên file là đủ.
            String fileName = "swp-3bf01-firebase-adminsdk-fbsvc-adf94962c4.json";
            InputStream serviceAccount = getClass().getClassLoader().getResourceAsStream(fileName);

            // Kiểm tra nếu không tìm thấy file thì báo lỗi rõ ràng
            if (serviceAccount == null) {
                throw new IOException("Không tìm thấy file cấu hình Firebase: " + fileName);
            }

            FirebaseOptions options = FirebaseOptions.builder()
                    .setCredentials(GoogleCredentials.fromStream(serviceAccount))
                    // Bạn nên thêm cả Storage Bucket nếu dùng Firebase Storage
                    // .setStorageBucket("swp-3bf01.appspot.com")
                    .build();

            // Chỉ khởi tạo Firebase nếu nó chưa được khởi tạo
            if (FirebaseApp.getApps().isEmpty()) {
                FirebaseApp.initializeApp(options);
                System.out.println("Firebase đã được khởi tạo thành công!");
            }
        } catch (IOException e) {
            // In lỗi ra để dễ dàng debug
            e.printStackTrace();
        }
    }

    // ✅ NÊN LÀM: Cung cấp Firestore như một Spring Bean
    // Điều này giúp bạn có thể @Autowired Firestore ở bất cứ đâu
    @Bean
    public Firestore getFirestore() {
        return FirestoreClient.getFirestore();
    }
}