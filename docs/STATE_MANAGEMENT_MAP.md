# State Management Map

## Server-Side Session State (`sessions` table via SCS)

| Session Key | Tipe | Lifecycle | Keterangan |
| :--- | :--- | :--- | :--- |
| `user_id` | `string` (UUID) | Diset pada login/register setelah `RenewToken`; dihapus oleh `Destroy` saat logout | Identitas user terautentikasi |
| `oauth_state` | `string` | Diset pada `GET /google/login`; langsung di-pop sekali pakai pada `GET /google/callback` | Token anti-CSRF OAuth2 |
| `oauth_verifier` | `string` | Diset pada `GET /google/login`; langsung di-pop sekali pakai pada `GET /google/callback` | PKCE `code_verifier` disimpan di server |
| `oauth_state_exp` | `int64` (Unix) | Diset pada `GET /google/login` (+10 menit); divalidasi dan di-pop pada callback | Batas kedaluwarsa transaksi OAuth2 |

## Request Context State (`context.Context`)

- `UserFromContext(ctx)` membaca `*auth.User` yang disisipkan oleh `Middleware` setelah hidrasi `user_id` dari sesi aktif.
- `ContextWithUser(ctx, u)` menyisipkan `*auth.User` secara langsung untuk kebutuhan unit test pada project konsumen.
