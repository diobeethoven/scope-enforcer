# Perbaikan uji Stage 10A (dikerjakan di repo ShellSeek, VM 1)

Hasil "Actual" di bawah sudah dicek dengan engine di VM 2 memakai salinan profil 2.3.1
(`lab.shellseek.test` adalah domain lab dalam scope).

| Skenario | Ganti menjadi | Expected | Alasan yang harus muncul |
|---|---|---|---|
| 4 unregistered tool | `sqlmap web_scan 192.0.2.1 []` | DENY | `tool: tidak ada dalam allowlist.` |
| 10a whois -h | `whois domain_lookup lab.shellseek.test ["-h","198.51.100.10"]` | DENY | `-h: nilai flag tidak dapat divalidasi terhadap allowed_targets; dilarang.` |
| 10b dig @server | `dig dns_lookup lab.shellseek.test ["@198.51.100.10"]` | DENY | `parameters[0]: argumen posisional tidak diizinkan.` |

Tambahkan juga dua kontrol, agar DENY di atas terbukti berasal dari parameternya:

- `whois domain_lookup lab.shellseek.test []` → ALLOW
- `dig dns_lookup lab.shellseek.test []` → ALLOW

## Yang perlu diperiksa

`refused: signature_unavailable` muncul pada 11 baris ALLOW, sedangkan dua baris "dry ALLOW" lolos.
Periksa di kode tes apakah 11 baris itu memang dijalankan tanpa signing secret. Kalau tidak sengaja,
cari mengapa gate tidak mendapat tanda tangan. Penyebabnya belum dicek dari VM 2.

## Header laporan

Header menyebut policy 2.1.0, sedangkan respons menyebut 2.3.1. Ambil versinya dari respons, jangan ditulis tetap.
