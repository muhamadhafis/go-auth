# Known Issues & Operational Notes

1. **Nama Tabel `sessions` Tetap pada `pgxstore`:**
   `alexedwards/scs/pgxstore` membaca dan menulis tabel bernama `sessions`. Jika project konsumen sudah memiliki tabel `sessions` dengan struktur berbeda, gunakan schema PostgreSQL terpisah melalui `search_path` pada konfigurasi `pgxpool` atau ganti store menggunakan `WithSessionStore`.
2. **Cookie `Secure` pada Localhost HTTP:**
   Secara default `CookieSecure` bernilai `true`. Saat menjalankan demo atau pengembangan lokal tanpa HTTPS, set `AUTH_COOKIE_SECURE=false` atau `auth.WithCookieSecure(false)`.
3. **Frontend Cross-Domain (SPA Beda Domain):**
   Jika frontend berada di domain berbeda dari API Go, tambahkan origin frontend melalui `WithTrustedOrigins(...)` (atau `AUTH_TRUSTED_ORIGINS`), pasang middleware CORS dengan `Access-Control-Allow-Credentials: true`, dan sesuaikan `a.SessionManager().Cookie.SameSite = http.SameSiteNoneMode` dengan HTTPS aktif.
4. **Modifikasi `SameSite` ke `Strict` saat Google Login Aktif:**
   Mengubah `a.SessionManager().Cookie.SameSite = http.SameSiteStrictMode` menyebabkan browser tidak mengirim cookie sesi saat Google mengarahkan balik ke `/google/callback`, sehingga validasi `state` akan gagal.
5. **Batas Transaksi Hook `OnRegister`:**
   Hook `OnRegister` dijalankan setelah commit penyimpanan baris `auth_users` agar pemanggilan layanan eksternal tidak menahan lock database. Jika hook mengembalikan error, baris user tetap tersimpan sehingga consumer perlu membuat inisialisasi profil yang idempoten.
