# Component Tokens (Demo Testing UI)

CSS tokens in `cmd/demo/ui/index.html` adapt automatically to system Light and Dark appearances (`prefers-color-scheme`) with every foreground/background pairing verified at ≥ 4.75:1 contrast (WCAG AA):

| Token | Light Mode | Dark Mode | Role |
| :--- | :--- | :--- | :--- |
| `--bg` | `#f5f5f4` | `#0c0d10` | Page canvas background |
| `--surface` | `#ffffff` | `#16181d` | Primary card surface |
| `--surface-alt` | `#fafaf9` | `#111318` | Inputs, segmented tabs, and code inspector |
| `--ink` | `#18181b` | `#f4f4f5` | Primary copy & headings (≥ 16:1) |
| `--muted` | `#52525b` | `#a1a1aa` | Secondary copy & hints (≥ 6.9:1) |
| `--border` | `#d4d4d8` | `#2e323c` | Hairline separators & control frames |
| `--accent` | `#0f5bd8` | `#4f8ff7` | Primary interactive actions, focus ring, & active role tier |
| `--accent-ink` | `#ffffff` | `#09111f` | Text on `--accent` (≥ 5.9:1) |
| `--ok` / `--ok-bg` | `#15803d` / `#f0fdf4` | `#4ade80` / `#0b2416` | Success / verified status (≥ 4.79:1) |
| `--err` / `--err-bg` | `#b91c1c` / `#fef2f2` | `#f87171` / `#2b1215` | Error / denied status (≥ 5.91:1) |
| `--warn` / `--warn-bg` | `#a16207` / `#fefce8` | `#facc15` / `#261f0a` | Warning / local demo notice (≥ 4.76:1) |
| `--radius` / `--radius-sm` | `12px` / `8px` | `12px` / `8px` | Card & control corner radius |
