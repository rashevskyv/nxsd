# nxsd

Reads a Nintendo Switch SD card on the PC, with the owner's own keys. Stage 0 is a read-only probe.

Download from [Releases](https://github.com/rashevskyv/nxsd/releases):

| System | File |
|---|---|
| Windows 64-bit | `nxsd.exe` |
| Linux x86-64 | `nxsd` (run `chmod +x nxsd` first) |

Neither file needs a .NET runtime. There is no macOS build: macOS gives no way to set the FAT archive
attribute of a folder without root, and the console needs that attribute.

### Linux

- Linux support is new. It is **not tested on a real card or console yet**. Back up the card before the first `apply`.
- Mount the card with the kernel `vfat` driver (FAT32) or `exfat` driver (Linux 6.7 or later), as your own user.
  A FUSE driver does not work. `apply` checks this and stops before it installs anything.
- Eject the card with "Safely remove" before you take it out.

To build it yourself:

    dotnet build src/Nxsd -c Release
    nxsd selftest
    nxsd probe --sd H:\ [--out D:\git\dev\nxsd\out]

The probe never writes to the card and never prints key material. Output: `out\probe.json` and
`out\apprecdb-header-diff.txt`. Each step fails soft and records its error in the JSON.

## Stage packages

    nxsd stage --sd ROOT --work DIR\work --nsp FILE...

Use `--nsp` for .nsp, .nsz, .xci and .xcz files. You can mix formats and repeat the option.
Stage reads PFS0 packages and the secure partition of game cards. It skips system update titles.
Allow space on the work drive for the decompressed NCAs plus 64 MiB.
Stage writes GameCard headers as System and records each logical NCA's `stored_sha256` in
`stage-report.json`. A warning for `converted_header: other` means that all section hashes
passed but the original content ID could not be reproduced.

## Apply

    nxsd apply --work DIR\work --sd ROOT --confirm-write [--verify full|quick]

`--verify quick` replaces the full read-back of each copied NCA with a check of the part count, the exact part sizes and the first and last 4 MiB of every part (whole part up to 8 MiB), read from the device and compared with the staged parts. All other checks stay. Run `verify-nca` later for the full check.

## Verify registered NCA folders

    nxsd verify-nca --sd ROOT [--keys DIR] [--id <32 hex>[,...]] [--nsp FILE]

This read-only command checks all emuMMC `registered` NCA folders or the selected IDs.
It prints the logical size, content database size when known, and SHA-256 content ID result.
For matching NSP entries it compares logical bytes, counts unmatched tails, and shows at most
10 differing ranges as hexadecimal offsets `[start,end)`. The end offset is excluded.
It exits with 0 on success and 1 for mismatches, missing IDs, or read errors.

## MCP server

    nxsd mcp

`nxsd mcp` serves MCP over stdin and stdout: one JSON-RPC message per line, protocol 2025-06-18.
Each tool runs the same command line as above, so the commands stay the only implementation.
Add it to Claude Code with:

    claude mcp add --transport stdio nxsd -- "C:\path\to\nxsd.exe" mcp

Read-only tools: `selftest`, `probe`, `preflight`, `index_dump`, `verify_meta`, `list_save`,
`scan_saves`, `verify_nca`, `inspect`, `restore_plan`, `pending`, `check_target`.

Tools that change the card or the work folder: `stage` (only with `remove`, `move` or
`discard_rollback`), `apply`, `restore`, `dismiss`, `purge_trash`. Each needs `"confirm": true`, or
it returns an error and does nothing. `restore` with `force` can overwrite newer data. `purge_trash`,
`dismiss` and `discard_rollback` cannot be undone.

An unknown argument, a wrong type, or a file name that starts with `--` is an error.

A tool's output is its exit code and the command's text output. A call can run for minutes.
The server answers nothing else during that time, so do not stop it while `apply` runs.
