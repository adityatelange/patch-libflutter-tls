# patch-flutter-tls

A Python script that patches an APK's bundled `libflutter.so` files to disable Flutter's TLS verification for Android apps.

## Background

Flutter's TLS verification can cause issues when trying to intercept and analyze network traffic using tools like Burp Suite. By patching libflutter.so, you can disable TLS verification and allow these tools to intercept the traffic for analysis.

The idea of disabling Flutter TLS verification by targeting `ssl_verify_peer_cert` comes from [Jeroen Beckers @TheDauntless](https://github.com/TheDauntless) at https://github.com/NVISOsecurity/disable-flutter-tls-verification. Early versions of this script used the byte patterns from that project; the current version instead locates the function semantically from the binary itself. Thanks to Jeroen and NVISO for their work on this topic.

Using a Frida-based approach was crashing the app and sometimes caused the device to reboot. In practice, Frida-based TLS bypass typically also requires a _rooted_ device (or other advanced instrumentation) to reliably hook the right processes/libraries at runtime.

Also, the upstream Frida script is not compatible with Frida 17.x, so I decided to create a patching script that modifies `libflutter.so` directly. This way, you can patch the file _once_ and use it on any device without needing to run a Frida script — including non-rooted devices.

> [!Note]
> After patching and signing the APK, you can capture traffic on non-rooted devices as well; as long as you can route the app's traffic through your proxy (e.g., via Wi‑Fi proxy settings, a VPN-based tunnel, or other traffic redirection).
>
> Patching `libflutter.so` for TLS verification will not make the app proxy-aware. It only disables TLS verification so HTTPS traffic can be intercepted.
> You still need to patch other aspects of the app (e.g., network configuration, certificate pinning, etc.) to ensure the app's traffic is properly routed through your proxy.

## Requirements

- Python 3.8+
- [Capstone](https://github.com/capstone-engine/capstone) (`capstone>=5.0`) — required for disassembly-based target detection.
- [Keystone](https://github.com/keystone-engine/keystone) (`keystone-engine>=0.9.2`) — required to assemble ARM/ARM64 return stubs.

Both dependencies are declared in `pyproject.toml` and are installed automatically by `uv tool install` or when running from a clone with `uv run`.

## Usage

1. Install the tool with `uv` or run it directly.

   ```sh
   uv tool install git+https://github.com/adityatelange/patch-flutter-tls
   patch-flutter-tls com.app.apk
   ```

   Or run directly after git cloning:

   ```sh
   uv run patch-flutter-tls com.app.apk
   ```

   This produces a new file next to the input:
   - `com.app_patched.apk`

   The script searches the APK for every `libflutter.so` (across all ABIs such as `arm64-v8a`, `armeabi-v7a`, `x86_64`, etc.), finds `ssl_verify_peer_cert` in each one, patches it, and writes an updated APK.

   Useful extra:

   ```sh
   # Show what would be patched (address, evidence) without writing anything
   uv run patch-flutter-tls --dry-run -v com.app.apk
   ```

2. (Optional but recommended) Patch `network-security-config` to trust user-installed certificates.

   Disabling Flutter TLS verification alone is often not enough for interception workflows.
   You should also patch the app's `network-security-config` and allow `user` certificates.
   I recommend using [patch-netsec-conf](https://github.com/adityatelange/patch-netsec-conf) for this step.

   This produces a new file next to the input:
   - `com.app_patched_nons.apk`

3. Sign the patched APK using your preferred signing tool.

   > Any APK modification invalidates the original signature. You must re-sign before installing.
   > I recommend using [APK Explorer & Editor (AEE)](https://github.com/apk-editor/APK-Explorer-Editor) for this step.

## How the target is found (no per-version patterns)

The script locates `ssl_verify_peer_cert` semantically, straight from the
binary, with no hardcoded byte patterns or per-version offsets:

1. **Function boundaries come from the ELF unwind tables.** `.eh_frame_hdr` is
   preferred, with `.ARM.exidx` as the fallback for ARM builds, so every error
   call site can be mapped to its containing function.
2. **Reason codes are recovered from the build itself.** BoringSSL keeps its
   reason strings in a sorted table (`kOpenSSLReasonValues`, packed as
   `lib << 26 | key << 15 | offset`) pointing into the NUL-separated
   `kOpenSSLReasonStringData` blob in `.rodata`. The script reads the numeric
   values of `SSL_R_CERTIFICATE_VERIFY_FAILED`, `SSL_R_OCSP_CB_ERROR` and
   `SSL_R_SERVER_CERT_CHANGED` from the binary (falling back to built-in
   defaults for any code it cannot recover).
3. **`ERR_put_error` call sites are recovered by disassembling `.text`.**
   `OPENSSL_PUT_ERROR(SSL, reason)` compiles to
   `ERR_put_error(lib, reason, __FILE__, __LINE__)`. The scan tracks register
   and stack arguments, resolves pc-relative string materialisation
   (`adrp`/`add`, ARM literal pools with `add pc`, x86 `lea rip`), and follows
   small helper functions such as LLVM's outlined `__FILE__` helpers to
   recover the arguments. `ERR_put_error` itself is identified as the callee
   of most calls carrying a source file path.
4. **Candidate functions are scored.** Each function containing
   `ERR_put_error` sites gets points for:
   - raising `CERTIFICATE_VERIFY_FAILED` (+4), `OCSP_CB_ERROR` (+4), and/or
     `SERVER_CERT_CHANGED` (+2);
   - having `ssl/handshake.cc` call sites (+2 for one, +1 more for two or more);
   - having at least three `ERR_put_error` call sites (+1);
   - making an indirect call in its body (+1).

   A function raising both `CERTIFICATE_VERIFY_FAILED` and `OCSP_CB_ERROR` is
   accepted as a strong match if it scores at least 8. Otherwise the script
   falls back to a unique candidate scoring at least 4 that has an
   `ssl/handshake.cc` error site and an indirect call.
5. **The winner is validated and patched.** It must have a unique top score,
   raise only `ERR_LIB_SSL` errors, and begin with a plausible function-entry
   instruction. Its virtual address is translated to a file offset through the
   ELF section mapping, then the entry is overwritten with an
   architecture-specific `return ssl_verify_ok` stub (NOP-padded up to 16 bytes
   or the function size).

If the `.text` section or unwind tables are missing, Capstone is unavailable,
`ERR_put_error` cannot be identified, no unique candidate matches, the
candidate's entry does not look valid, or the target cannot be mapped to a
file offset, the script explains why and refuses to patch.
`--dry-run -v` prints the address, score, recovered reason codes, and call-site
evidence so you can inspect the decision before patching.

## Options

```sh
$ uv run patch-flutter-tls -h
usage: patch_libflutter_tls.py [-h] [--dry-run]
                               [--force-arch {arm,arm64,x64,x86}] [-v]
                               apk_path

Patch APK files to disable Flutter TLS verification.

positional arguments:
  apk_path              Input APK file path

options:
  -h, --help            show this help message and exit
  --dry-run             analyse the APK and report what would be patched, write nothing
  --force-arch {arm,arm64,x64,x86}
                        ignore the ELF machine field and use this architecture
  -v, --verbose         verbose analysis output
```

## Disclaimer

> [!WARNING]
> This script is intended for educational and testing purposes only. Use it responsibly and ensure you have permission to modify the APKs you are working with. The author is not responsible for any misuse of this script.

This script may not work with all versions of Flutter or all devices, and it may cause instability in the app. Use it at your own risk.
