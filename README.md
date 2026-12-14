# Skyrise Sprawdzanie

Otwartoźródłowy, mało inwazyjny kolektor read-only (Windows 10/11 + Linux) do sprawdzania graczy Minecrafta (SS / sprawdzanie). Zbiera wyłącznie surowe fakty techniczne bez lokalnej logiki werdyktu.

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

## Prywatność
Szczegóły tego, co jest zbierane i czego klient nigdy nie dotyka, opisuje [PRIVACY.md](PRIVACY.md).
