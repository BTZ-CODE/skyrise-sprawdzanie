# Prywatność (`mc-triage-client`)

Klient działa wyłącznie w trybie **user-mode, read-only** — nie instaluje sterowników, nie modyfikuje plików ani rejestru i nie zawiera ukrytej logiki oceny.

## Co dokładnie zbiera
- **Sieć i DNS:** rekordy `SRV`/`A`/`AAAA` dla sprawdzanej domeny (systemowy DNS + `1.1.1.1`), wpisy w pliku `hosts` pasujące do tej domeny, migawki gniazd TCP procesów Java (`t0` i `t1`), listę interfejsów sieciowych i tras domyślnych.
- **Procesy Java i mody:** PID, `parent_pid`, ścieżkę binarki, czas startu, zredagowany `CommandLine`, listę plików `.jar` z aktywnych katalogów modów (metadane `fabric.mod.json`/`mods.toml`/`MANIFEST.MF`, `sha256`, `sha512`, `mtime`/`ctime`), listę paczek tekstur (tylko linia `resourcePacks:` z `options.txt` + struktura podmienionych modeli/shaderów) oraz opcjonalnie wynik `jcmd` (`VM.command_line` po redakcji i zagregowane pakiety z `GC.class_histogram -all`).
- **Dzisiejsza historia logów:** wyłącznie białolistowane zdarzenia (`Setting user`, `Connecting to <host>:<port>`, `Disconnected`, `Stopping!`) z dzisiejszych `latest.log` / `.log.gz`. Linie `[CHAT]` są odrzucane przed parsowaniem.
- **Artefakty OS:**
  - Windows: stan USN Journal (`FSCTL_QUERY_USN_JOURNAL`), do 5 ostatnich zdarzeń czyszczenia logów (`3079`/`104`/`1102`), stan i czas startu usług (`DPS`, `PcaSvc`, `SysMain`, `DiagTrack`, `EventLog`), `EnablePrefetcher`, uchwyty `PROCESS_VM_*` do procesów Java, załadowane DLL i ich podpisy cyfrowe, top 50 ostatnich wpisów BAM i Prefetch, metadane `$I*` z Kosza z ostatnich 24 h (po filtrze prywatności) oraz listę woluminów.
  - Linux: `euid`, `yama/ptrace_scope`, `/etc/ld.so.preload`, `TracerPid`, wyłącznie zmienne `LD_PRELOAD`/`LD_LIBRARY_PATH` z `environ`, deskryptory `(deleted)`/`/dev/shm`/`memfd`, nietypowe mapowania `.so` w `/proc/<pid>/maps` oraz obce procesy otwierające `/proc/<mc_pid>/mem`.

## Czego NIGDY nie zbiera
- Haseł, plików cookie, baz i profili przeglądarek (Chrome, Edge, Firefox, Brave, Opera, Vivaldi, Chromium).
- Danych Discorda (`Local Storage`), kluczy `.ssh`, `.gnupg`, `.aws`, `.kube`.
- Plików kont i tokenów launcherów (`_IAS_ACCOUNTS*`, `launcher_accounts.json`, `launcher_profiles.json`, `accounts.json`, `servers.dat`, `app.db`, `ias.json`).
- Prywatnego czatu z gry ani zawartości usuwanych plików (z Kosza czytane są tylko nagłówki `$I*`, nigdy `$R*`).
- Tokenów sesji w `CommandLine` i `jcmd`: flagi `--accessToken`, `--clientId`, `--xuid`, `--*Token`, `--*Secret`, `--*Password`, właściwości `-D...Password=...` oraz surowe tokeny JWT są zastępowane przez `[REDACTED]` jeszcze przed zapisaniem raportu.

## Jak sprawdzić samemu przed wysyłką
Uruchom z flagą `--dry-run`:
```text
mc-triage-client --dry-run --target play.twojserwer.pl
```
Klient zapisze pełny JSON lokalnie (`triage_report.json`) bez łączenia się z API — możesz go otworzyć w dowolnym edytorze i obejrzeć każde wysłane pole. Podczas normalnego skanu możesz też dodać `--save-copy`, żeby zachować lokalną kopię dokładnie tego raportu, który wyszedł do API.
