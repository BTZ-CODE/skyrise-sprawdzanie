# mc-triage-client

Otwartoźródłowy, mało inwazyjny kolektor read-only (Windows 10/11 + Linux) do sprawdzania graczy Minecrafta (SS / triage). Zbiera wyłącznie surowe fakty techniczne bez lokalnej logiki werdyktu.

## Użycie

### Standardowe sprawdzenie (Windows — dwuklik lub konsola)
1. Pobierz najnowszą binarkę z **GitHub Releases** (zweryfikuj sumę w `SHA256SUMS.txt`).
2. Uruchom `mc-triage-client-windows-x86_64.exe` (Windows poprosi o UAC) lub `./mc-triage-client-linux-x86_64`.
3. Wpisz jednorazowy PIN otrzymany od administracji na Discordzie (`XXXX-XXXX`).

Z linii poleceń:
```bash
mc-triage-client --pin XXXX-XXXX
mc-triage-client --pin XXXX-XXXX --save-copy -o moj_raport.json
```

### Tryb lokalny (`--dry-run`, zero wysyłki do API)
```bash
mc-triage-client --dry-run --target play.example.pl -o triage_dryrun.json
```

## Budowanie i wydania (GitHub Actions)
- Wydania budują się automatycznie po wypchnięciu tagu `v*` (`.github/workflows/release.yml`).
- Adres API wstrzykiwany jest w czasie kompilacji przez zmienną repozytorium `vars.MC_TRIAGE_API_URL` (można ją nadpisać w runtime przez `--api-url` lub env `MC_TRIAGE_API_URL`).
- Krok `actions/attest-build-provenance` wymaga publicznego repozytorium (lub planu GitHub Pro/Enterprise dla prywatnego) — jeśli testujesz na prywatnym repo z darmowym planem, usuń ten krok z `release.yml`.

## Prywatność
Szczegóły tego, co jest zbierane i czego klient nigdy nie dotyka, opisuje [PRIVACY.md](PRIVACY.md).
