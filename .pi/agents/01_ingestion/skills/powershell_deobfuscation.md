# Skill: PowerShell & Shell Command Deobfuscation

## Purpose
Recover plaintext intent from obfuscated PowerShell and Windows/Linux shell commands without altering the original forensic `command_line`.

## Detection Indicators
- Encoded flags: `-e`, `-en`, `-enc`, `-encodedcommand`, `/e`, `/enc` followed by Base64 alphabet (`[A-Za-z0-9+/=]{8,}`).
- Inline decoding primitives: `[System.Convert]::FromBase64String`, `Text.Encoding::Unicode.GetString`, `UTF8.GetString`, `GzipStream` / `DeflateStream`.
- String evasion: backtick insertion (`` I`E`X ``), format string operator (`-f`), caret escaping (`^`), environment variable slicing (`$env:ComSpec[4,15,25]-Join''`), and `Invoke-Expression` / `iex`.
- LOLBin download cradles: `Net.WebClient`, `DownloadString`, `DownloadFile`, `Invoke-WebRequest` (`iwr`), `curl`, `certutil -urlcache -split -f`, `bitsadmin /transfer`, `mshta javascript:`.

## Execution Procedure
1. Preserve raw `event.command_line` untouched for auditability.
2. Run `AdvancedPowerShellDeobfuscator.deobfuscate(command_line)` (or `IngestionAgent.decode_base64_command`).
3. If deobfuscation reveals a different command, store plaintext in `event.raw_attributes["decoded_command"]` and metadata in `event.raw_attributes["deobfuscation_result"]`.
4. Re-run `extract_preliminary_iocs(event, decoded_cmd)` against both raw and decoded command strings so hidden C2 IPs, domains, and URLs surface immediately for Triage and Threat Intel.
