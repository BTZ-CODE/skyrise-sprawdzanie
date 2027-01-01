# Skyrise Sprawdzanie

Mało inwazyjny kolektor read-only z publicznie dostępnym kodem źródłowym (Windows 10/11 + Linux) do sprawdzania graczy Minecrafta (SS / sprawdzanie). Zbiera wyłącznie surowe fakty techniczne bez lokalnej logiki werdyktu.

## Licencja

**Autor: Balthasar Nowak.** © 2026–2027. Kod jest dostępny na warunkach [Licencji do użytku własnego 1.0](LICENSE) (source-available, nie licencja open source). Dozwolony jest własny, niekomercyjny użytek i prywatne modyfikacje z zachowaniem autorstwa. Rozpowszechnianie, sprzedaż i udostępnianie jako usługi wymagają odrębnej zgody, z wyjątkami określonymi w licencji. Warunki nie cofają skutecznie przyznanych praw do starszych wersji ani licencji zależności.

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

## Diagnostyka kompletności (wydanie v1.3.2)

Format API nadal ma `schema_version: "1.0"`. W istniejącej sekcji
`collector_diagnostics` klient raportuje także niepełne odczyty:
- Linux: `linux.proc.<PID>.status`, `.environment`, `.maps`, `.fds`
  i `linux.proc_mem_openers`;
- Windows: `windows.memory` podaje liczbę procesów, których nie udało się otworzyć;
- obie platformy: `process.identity.<PID>` rozróżnia proces o potwierdzonej
  tożsamości od procesu zakończonego, zmienionego lub niedostępnego. Korelacja
  migawek i jcmd nie zakładają już, że sam PID wystarcza.

Puste listy, `tracer_pid: 0` i brak pól opcjonalnych przy statusie innym
niż `ok` są wartościami zgodności schematu, a nie potwierdzeniem braku
artefaktów. Dane częściowe pozostają dostępne do ręcznej oceny. Backend
w obecnej wersji wyświetla diagnostykę; jego automatyczna punktacja nie jest
zmieniana przez ten klient.

Testy regresji używają syntetycznych przypadków odczytu, tożsamości procesu,
połączeń oraz klasyfikacji jednolitych obszarów wykonywalnych. Prawdziwy
HotSpot/OpenJ9, Windows 10/11 i dystrybucje Linux wymagają osobnych testów
na zgodnych maszynach testowych. Samo wystąpienie pamięci wykonywalnej JVM
nie stanowi dowodu oszustwa.
