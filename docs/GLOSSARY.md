# Glossary

- **Identifier:** Input tunggal pada proses login lokal yang menerima baik `email` maupun `username` secara case-insensitive.
- **PHC String:** Format teks terstruktur (`$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>`) untuk menyimpan algoritma, versi, parameter, salt, dan hash Argon2id dalam satu kolom.
- **PKCE (Proof Key for Code Exchange):** Mekanisme OAuth2 dengan `code_verifier` dan `code_challenge` (`S256`) untuk mencegah penyalahgunaan authorization code.
- **Session Fixation:** Serangan ketika penyerang menetapkan ID sesi sebelum login; dimitigasi dengan memanggil `RenewToken` setiap kali autentikasi berhasil.
- **Account Linking:** Penautan identitas eksternal (`auth_oauth_accounts`) ke baris user yang sudah ada (`auth_users`) setelah `email_verified == true` terkonfirmasi.
- **Headless API:** Method pada `*Auth` (`Register`, `Authenticate`, `SetUsername`, `SetPassword`, `ChangePassword`, `LoginSession`, `LogoutSession`) yang dapat dipanggil langsung oleh handler kustom tanpa memakai `a.Handler()`.
