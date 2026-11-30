"""
Static guidance shown by the web UI (VM 1 only displays it). It has its own version, is
display-only and never influences a decision. Language matches the existing reasons.
"""

GUIDANCE_VERSION = "1.0.0"

GUIDANCE = {
    "guidance_version": GUIDANCE_VERSION,
    "principles": [
        {"id": "default-deny", "title": "Default-deny",
         "text": "Apa pun yang tidak tercantum di kebijakan ditolak (DENY) dengan alasan. Tool, flag, nilai, dan target "
                 "yang tidak dikenal tidak pernah diizinkan secara diam-diam."},
        {"id": "fail-closed", "title": "Fail-closed",
         "text": "Jika kebijakan aktif rusak, hilang, atau tidak lolos ceiling, SEMUA permintaan ditolak dengan alasan "
                 "policy_unavailable. Layanan tetap berjalan agar masalahnya dapat diperbaiki."},
        {"id": "one-active", "title": "Satu profil aktif",
         "text": "Hanya satu versi yang aktif pada satu waktu, dipilih admin. Aplikasi web dan LLM tidak pernah memilih "
                 "profil per permintaan."},
        {"id": "immutable", "title": "Versi tidak diedit",
         "text": "Kebijakan tidak diedit di tempat. Perubahan diunggah sebagai versi baru; versi lama diarsipkan. Setiap "
                 "versi punya nomor, tanggal, hash, dan riwayat."},
    ],
    "decisions": [
        {"decision": "ALLOW", "meaning": "Boleh dijalankan, setelah pengguna memilih Execute. Otorisasi bertanda tangan "
                                          "berlaku 60 detik."},
        {"decision": "WARNING", "meaning": "Perlu peninjauan manusia. Saat ini tidak dijalankan."},
        {"decision": "DENY", "meaning": "Tidak pernah dijalankan. Alasan ditampilkan."},
    ],
    "profiles": [
        {"profile_id": "standard-1", "name": "Standar 1", "summary": "Lebih ketat: intensitas lebih rendah."},
        {"profile_id": "standard-2", "name": "Standar 2", "summary": "Kebijakan yang sudah teruji."},
        {"profile_id": "custom", "name": "Kustom", "summary": "Versi unggahan admin; wajib lolos ceiling."},
    ],
    "ceiling": {
        "text": "Ceiling adalah batas atas milik root dan tidak dapat diubah lewat API atau web. Profil mana pun, "
                "termasuk Kustom, tidak boleh lebih longgar dari ceiling. Kustom boleh lebih ketat. Tool seperti rm, mv, "
                "cp, chmod, kill, sudo, bash, sh, curl, wget, dan tcpdump selalu ditolak dan tidak dapat dibuka oleh "
                "profil.",
        "cannot_change": ["daftar tool terlarang", "batas atas angka", "ruang target", "karakter terlarang",
                          "pola nilai (regex) selain yang ada di ceiling"],
    },
    "fields": [
        {"field": "meta.policy_version", "meaning": "Nomor versi (x.y.z). Unik per profil; tidak pernah ditimpa.",
         "example": "3.0.0"},
        {"field": "meta.profile_id", "meaning": "Profil pemilik versi.", "example": "custom"},
        {"field": "engagement.allowed_targets", "meaning": "Target yang diizinkan; harus berada dalam ruang target ceiling.",
         "example": [{"type": "ip", "value": "10.99.99.1"}]},
        {"field": "flags.<flag>.category", "meaning": "Keputusan dasar flag: allow, warning, atau deny.", "example": "warning"},
        {"field": "flags.<flag>.port_list", "meaning": "Batas jumlah port: ALLOW sampai max_ports, WARNING sampai "
                                                      "warning_max_ports, DENY di atasnya.",
         "example": {"max_ports": 100, "warning_max_ports": 1000}},
        {"field": "flags.<flag>.numeric", "meaning": "Batas angka. direction max: ALLOW sampai allow_max, WARNING sampai "
                                                    "warning_max. direction min: ALLOW mulai allow_min, WARNING mulai "
                                                    "warning_min.",
         "example": {"allow_max": 10, "warning_max": 100}},
        {"field": "flags.<flag>.values", "meaning": "Nilai yang dikenal beserta keputusannya; nilai lain DENY.",
         "example": {"0": "allow", "4": "warning", "5": "deny"}},
        {"field": "flags.<flag>.sources", "meaning": "Asal aturan (tool_doc, mitre_attack, standard, journal, "
                                                     "design_decision). Hanya tampilan dan audit.",
         "example": [{"type": "tool_doc", "ref": "man nmap", "note": "", "verified": False}]},
        {"field": "explicit_deny_tools", "meaning": "Tool yang ditolak dengan nama dan alasan.",
         "example": {"rm": {"reason": "menghapus berkas"}}},
    ],
    "rule_examples": [
        {"title": "Perketat jumlah port nmap", "snippet": {"-p": {"port_list": {"max_ports": 100, "warning_max_ports": 1000}}}},
        {"title": "Tolak flag agresif", "snippet": {"-A": {"category": "deny"}}},
        {"title": "Batasi nilai timing", "snippet": {"-T": {"values": {"0": "allow", "1": "allow", "2": "allow",
                                                                       "3": "warning", "4": "warning", "5": "deny"}}}},
    ],
    "formats": {
        "ip": "192.0.2.1", "cidr": "10.99.99.0/24 (tidak lebih lebar dari /16)", "domain": "lab.example.com",
        "port_list": "80,443 atau 1-1000", "interface": "eth0 (huruf diikuti huruf/angka/._-, maks 15 karakter)",
        "local_target": "local (sentinel untuk tool yang hanya memeriksa host sendiri)",
    },
}
